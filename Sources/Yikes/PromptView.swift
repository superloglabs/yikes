import AppKit
import SwiftUI
import YikesCore

/// The question shown when a rule refuses something and the program waits for an answer, and the
/// alert shown when something was refused without asking (`prompt` is nil).
/// Design: "Prompt / 06 — Single gray surface" in the Yikes Paper file.
struct PromptView: View {
    @ObservedObject var model: AppModel
    let alert: BlockAlert
    let prompt: PromptInfo?

    var event: SecurityEvent { alert.event }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 16) {
                ProgramIcon(path: event.processPath, responsible: responsibleApp)
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 10) {
                        (Text(event.processName).fontWeight(.bold).foregroundColor(Palette.ink)
                         + Text(responsibleApp.map { " from \($0.name)" } ?? "").foregroundColor(Palette.muted))
                            .font(.system(size: 22)).tracking(-0.22).lineLimit(1)
                        if alert.signing?.isStable != true { NotSignedChip() }
                    }
                    (Text(verb) + Text(target).fontWeight(.bold))
                        .font(.system(size: 13)).foregroundColor(Palette.ink)
                        .lineLimit(2).truncationMode(.middle)
                    Text(detail)
                        .font(.system(size: 12)).foregroundColor(Palette.muted).lineSpacing(2)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 2)
                }
                .padding(.top, 2)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 24).padding(.top, 22).padding(.bottom, 4)

            if prompt == nil { refusedButtons } else { questionButtons }
        }
        .frame(width: 556)
        .promptSurface()
    }

    /// Already refused: remember the answer, or let it through next time.
    var refusedButtons: some View {
        HStack(spacing: 8) {
            Button { model.denyFromAlert(alert) } label: {
                Label2("Deny forever", key: "⌘ esc", text: Palette.redText)
            }
            .buttonStyle(PromptButton(kind: .plain))
            .keyboardShortcut(.escape, modifiers: .command)
            .help("Refuse \(event.processName) for \(alert.protection?.title ?? "this") from now on, without an alert.")

            Spacer(minLength: 12)

            if alert.canAllowApp {
                Button { model.allowAppFromAlert(alert) } label: {
                    Label2("Allow forever", key: "⌘↩", text: Palette.ink)
                }
                .buttonStyle(PromptButton(kind: .plain))
                .keyboardShortcut(.return, modifiers: .command)
                .help("Touch ID. \(event.processName) may always do this.")
            }
            if model.canAllowProcess(event) {
                Button { model.allowProcessFromAlert(alert) } label: {
                    Label2("Allow once", key: "", text: Palette.ink)
                }
                .buttonStyle(PromptButton(kind: .plain))
                .help("Touch ID. Lets this process through until it quits.")
            }
            Button { model.dismissAlert() } label: {
                Label2("OK", key: "↩", text: .white, keyColor: .white.opacity(0.85))
            }
            .buttonStyle(PromptButton(kind: .filled(Palette.blue)))
            .keyboardShortcut(.defaultAction)
            Button("") { model.dismissAlert() }.keyboardShortcut(.cancelAction).frame(width: 0, height: 0).opacity(0)
        }
        .padding(.leading, 24).padding(.trailing, 20).padding(.top, 24).padding(.bottom, 22)
    }

    /// Waiting for an answer.
    var questionButtons: some View {
            HStack(spacing: 8) {
                Button { model.answer(alert, .denyForever) } label: {
                    Label2("Deny forever", key: "⌘ esc", text: Palette.redText)
                }
                .buttonStyle(PromptButton(kind: .plain))
                .keyboardShortcut(.escape, modifiers: .command)
                .help("Never ask about \(event.processName) for \(alert.protection?.title ?? "this") again: always refuse.")

                Button { model.answer(alert, .deny) } label: {
                    Label2("Deny", key: "esc", text: .white, keyColor: .white.opacity(0.85))
                }
                .buttonStyle(PromptButton(kind: .filled(Palette.red)))
                .keyboardShortcut(.cancelAction)

                Spacer(minLength: 12)

                if alert.canAllowApp {
                    Button { model.answer(alert, .allowForever) } label: {
                        Label2("Allow forever", key: "⌘↩", text: Palette.ink)
                    }
                    .buttonStyle(PromptButton(kind: .plain))
                    .keyboardShortcut(.return, modifiers: .command)
                    .help("Touch ID. \(event.processName) may always do this.")
                }

                Button { model.answer(alert, .allowOnce) } label: {
                    Label2("Allow once", key: "↩", text: .white, keyColor: .white.opacity(0.85))
                }
                .buttonStyle(PromptButton(kind: .filled(Palette.blue)))
                .keyboardShortcut(.defaultAction)
                .help("Touch ID. Lets this process through until it quits.")
            }
            .padding(.leading, 24).padding(.trailing, 20).padding(.top, 24).padding(.bottom, 22)
    }

    var verb: String {
        let action = event.kind == .execBlocked ? "run " : (event.isWrite == true ? "change " : "read ")
        return prompt == nil ? "was stopped from " + (event.kind == .execBlocked ? "running " : (event.isWrite == true ? "changing " : "reading "))
                             : "wants to " + action
    }

    var target: String {
        if event.kind == .execBlocked { return String((event.args ?? event.processName).prefix(160)) }
        return tilde(event.path)
    }

    /// What's at stake, then what the program is or why the rule fired.
    var detail: String {
        var parts: [String] = []
        if let risk = event.risk { parts.append(risk + ".") }
        if event.kind == .execBlocked || alert.protection?.id == "packageScripts" || event.risk == nil {
            parts.append(alert.reason.hasSuffix(".") ? alert.reason : alert.reason + ".")
        }
        if prompt == nil && alert.count > 1 { parts.append("Stopped \(alert.count) times in a row.") }
        if model.isInterpreter(event.processPath) {
            parts.append("\(event.processName) runs scripts: allowing it allows every script it runs.")
        }
        return parts.joined(separator: " ")
    }

    /// The app the process came from (Terminal, Conductor, VS Code), if it isn't the process itself.
    var responsibleApp: AppRef? {
        guard let path = event.responsiblePath, let app = AppRef(executable: path) else { return nil }
        if AppRef(executable: event.processPath)?.path == app.path { return nil }
        return app
    }
}

// MARK: Pieces

enum Palette {
    static let surface = Color(red: 0xF2 / 255, green: 0xF2 / 255, blue: 0xF4 / 255)
    static let ink = Color(red: 0x1D / 255, green: 0x1D / 255, blue: 0x1F / 255)
    static let muted = Color(red: 0x6E / 255, green: 0x6E / 255, blue: 0x73 / 255)
    static let faint = Color(red: 0x8E / 255, green: 0x8E / 255, blue: 0x93 / 255)
    static let red = Color(red: 0xE5 / 255, green: 0x48 / 255, blue: 0x4D / 255)
    static let redText = Color(red: 0xC4 / 255, green: 0x27 / 255, blue: 0x2D / 255)
    static let blue = Color(red: 0x0A / 255, green: 0x84 / 255, blue: 0xFF / 255)
}

extension View {
    /// The gray card the prompt (and alerts) sit on.
    func promptSurface() -> some View {
        background(Palette.surface, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous).strokeBorder(.black.opacity(0.12), lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
            .shadow(color: .black.opacity(0.08), radius: 3, y: 2)
            .shadow(color: .black.opacity(0.15), radius: 22, y: 18)
    }
}

extension EdgeInsets {
    /// Transparent space around the card so its shadow isn't cut off by the panel's edges.
    /// The large shadow fades out about 44pt from the card and is offset 18pt down.
    static let promptShadow = EdgeInsets(top: 32, leading: 48, bottom: 64, trailing: 48)
}

/// An app bundle, found from an executable inside it.
struct AppRef {
    let path: String
    let name: String

    init?(executable: String) {
        var url = URL(fileURLWithPath: executable)
        while url.path != "/" {
            if url.pathExtension == "app" {
                path = url.path
                name = FileManager.default.displayName(atPath: url.path).replacingOccurrences(of: ".app", with: "")
                return
            }
            url.deleteLastPathComponent()
        }
        return nil
    }

    var icon: NSImage { NSWorkspace.shared.icon(forFile: path) }
}

/// The program's icon as macOS shows it: the app's icon, or the "exec" icon for command-line
/// tools. The app it came from is the badge.
struct ProgramIcon: View {
    let path: String
    let responsible: AppRef?

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: AppRef(executable: path)?.path ?? path))
                .resizable().frame(width: 60, height: 60)
            if let responsible {
                Image(nsImage: responsible.icon).resizable().frame(width: 20, height: 20)
                    .frame(width: 26, height: 26)
                    .background(.white, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(.black.opacity(0.12), lineWidth: 1))
                    .shadow(color: .black.opacity(0.15), radius: 1.5, y: 1)
                    .offset(x: 6, y: 6)
            }
        }
        .frame(width: 60, height: 60)
    }
}

struct NotSignedChip: View {
    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 10)).foregroundColor(Palette.red)
            Text("Not signed").font(.system(size: 11, weight: .semibold)).foregroundColor(Palette.redText)
        }
        .padding(.vertical, 2).padding(.leading, 6).padding(.trailing, 7)
        .background(Palette.red.opacity(0.14), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
        .fixedSize()
    }
}

/// Button title with its keyboard shortcut.
struct Label2: View {
    let title: String
    let key: String
    var text: Color
    var keyColor: Color = Palette.faint

    init(_ title: String, key: String, text: Color, keyColor: Color = Palette.faint) {
        self.title = title
        self.key = key
        self.text = text
        self.keyColor = keyColor
    }

    var body: some View {
        HStack(spacing: 6) {
            Text(title).font(.system(size: 13, weight: .medium)).foregroundColor(text)
            Text(key).font(.system(size: 11)).foregroundColor(keyColor)
        }
    }
}

struct PromptButton: ButtonStyle {
    enum Kind { case plain, filled(Color) }
    let kind: Kind

    func makeBody(configuration: Configuration) -> some View {
        Group {
            switch kind {
            case .plain:
                // No border: an inside border reads as a dark rim and makes the button look thinner
                // than the filled ones next to it. Both get the same soft shadow.
                configuration.label
                    .padding(.vertical, 5).padding(.horizontal, 10)
                    .background(.white, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .shadow(color: .black.opacity(0.12), radius: 1, y: 0.5)
            case .filled(let color):
                configuration.label
                    .padding(.vertical, 5).padding(.horizontal, 10)
                    .background(color, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .shadow(color: .black.opacity(0.12), radius: 1, y: 0.5)
            }
        }
        .opacity(configuration.isPressed ? 0.75 : 1)
        .contentShape(Rectangle())
    }
}

/// "~/.ssh/id_ed25519" instead of "/Users/you/.ssh/id_ed25519".
func tilde(_ p: String) -> String { (p as NSString).abbreviatingWithTildeInPath }
