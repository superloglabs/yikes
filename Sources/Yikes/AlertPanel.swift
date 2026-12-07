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
}

/// Shows Yikes' own floating alert when something is blocked.
@MainActor
final class AlertPanel {
    private var panel: NSPanel?
    private weak var model: AppModel?

    init(model: AppModel) { self.model = model }

    func show() {
        guard let model else { return }
        if panel == nil {
            let p = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 460, height: 300),
                            styleMask: [.titled, .closable, .fullSizeContentView, .nonactivatingPanel],
                            backing: .buffered, defer: false)
            p.titleVisibility = .hidden
            p.titlebarAppearsTransparent = true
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
            let f = screen.visibleFrame
            panel.setFrameOrigin(NSPoint(x: f.midX - panel.frame.width / 2, y: f.midY - panel.frame.height / 2))
        }
        panel.orderFrontRegardless()
    }

    func hide() { panel?.orderOut(nil) }
}

struct AlertView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        if let alert = model.alerts.first {
            content(alert)
        } else {
            EmptyView()
        }
    }

    func content(_ a: BlockAlert) -> some View {
        let e = a.event
        return VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "hand.raised.fill")
                    .font(.system(size: 28)).foregroundStyle(.red)
                VStack(alignment: .leading, spacing: 3) {
                    Text(headline(a)).font(.headline).fixedSize(horizontal: false, vertical: true)
                    Text(a.protection?.title ?? "Yikes")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
            }

            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 6) {
                if e.kind != .execBlocked {
                    row("File", Probes.tilde(e.path))
                }
                row("Program", Probes.tilde(e.processPath))
                row("Signed by", a.signing?.signerDescription ?? "unknown")
                if !e.lineage.isEmpty {
                    row("Started by", e.lineage.joined(separator: " ← "))
                }
                if let args = e.args, !args.isEmpty {
                    row("Command", String(args.prefix(240)))
                }
                row("Why", a.reason)
            }
            .font(.callout)

            if a.count > 1 {
                Text("Blocked \(a.count) times in a row.").font(.caption).foregroundStyle(.secondary)
            }
            if !a.canAllowApp, a.event.kind != .execBlocked || a.protection?.id == "packageScripts" {
                Text(noAllowExplanation(a))
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if model.alerts.count > 1 {
                Text("\(model.alerts.count - 1) more alert\(model.alerts.count > 2 ? "s" : "") waiting.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            HStack {
                if a.canAllowApp {
                    Button("Always allow \(e.processName)") { model.allowAppFromAlert(a) }
                        .help("Touch ID. \(e.processName) can always access these files.")
                }
                if model.canAllowProcess(e) {
                    Button("Allow this process") { model.allowProcessFromAlert(a) }
                        .help("Touch ID. Lets pid \(e.pid) through until it quits.")
                }
                Spacer()
                Button("Open in Yikes") { model.openFromAlert(a) }
                Button("Dismiss") { model.dismissAlert() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .padding(.top, 8)
        .frame(width: 460)
    }

    func noAllowExplanation(_ a: BlockAlert) -> String {
        let name = a.event.processName
        if a.protection?.id == "packageScripts" {
            return "Install scripts can't be allowed: every package you install can ship one."
        }
        if a.signing?.isPlatform == true {
            return "\(name) can't be allowed permanently: it's a built-in tool any script can run, including a stealer's."
        }
        if a.signing?.teamID == nil {
            return "\(name) isn't signed by a developer, so there's no identity to allow permanently."
        }
        return "This protection blocks specific tools; there's no list of apps to add to."
    }

    func headline(_ a: BlockAlert) -> String {
        let e = a.event
        switch e.kind {
        case .execBlocked:
            return "Yikes stopped \(e.processName) from running"
        default:
            let verb = e.isWrite == true ? "changing" : "reading"
            return "Yikes stopped \(e.processName) from \(verb) \((e.path as NSString).lastPathComponent)"
        }
    }

    @ViewBuilder
    func row(_ label: String, _ value: String) -> some View {
        GridRow {
            Text(label).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
            Text(value).textSelection(.enabled).lineLimit(3).truncationMode(.middle)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
