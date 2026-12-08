import SwiftUI
import YikesCore

struct MainWindow: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        NavigationSplitView {
            List(selection: $model.selection) {
                Label("Overview", systemImage: "shield.lefthalf.filled").tag("overview")
                Section("Protections") {
                    ForEach(model.policy.protections) { p in
                        Label(Self.shortTitle(p), systemImage: Self.icon(p.id))
                            .lineLimit(1)
                            .badge(Text(model.isOn && model.isOn(p.id) ? "On" : "Off"))
                            .tag(p.id)
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 250, ideal: 270)
        } detail: {
            if let id = model.selection, let p = model.policy.protections.first(where: { $0.id == id }) {
                ProtectionDetail(model: model, protection: p)
            } else {
                OverviewDetail(model: model)
            }
        }
        .toolbar(removing: .title)
        .onAppear {
            let open = openWindow
            model.showMainWindow = { open(id: "main") }
        }
        .frame(minWidth: 900, minHeight: 620)
    }

    static func shortTitle(_ p: Protection) -> String {
        switch p.id {
        case "browsers": return "Browser sessions"
        case "registries": return "Git & registries"
        case "lures": return "Install lures"
        default: return p.title
        }
    }

    static func icon(_ id: String) -> String {
        switch id {
        case "lures": return "terminal"
        case "browsers": return "globe"
        case "keychain": return "key"
        case "sshKeys": return "key.horizontal"
        case "cloud": return "cloud"
        case "containers": return "cube"
        case "registries": return "arrow.up.doc"
        case "wallets": return "bitcoinsign.circle"
        case "dotfiles": return "doc.text"
        case "packageScripts": return "shippingbox"
        case "toolchain": return "hammer"
        default: return "shield"
        }
    }
}

struct Card<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.headline)
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10))
    }
}

struct ProtectionDetail: View {
    @ObservedObject var model: AppModel
    let protection: Protection

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header
                ruleCard
                if !protection.fileRules.isEmpty { filesCard }
                if protection.id != "packageScripts" && protection.alwaysAllowOffered { allowedCard }
                if !model.deniedApps(protection.id).isEmpty { deniedCard }
                if !protection.fileRules.isEmpty { accessorsCard }
            }
            .padding(24)
        }
    }

    var header: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                Text(protection.title).font(.title2.weight(.semibold))
                Text(protection.why).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Toggle("On", isOn: Binding(get: { model.isOn(protection.id) },
                                       set: { model.setProtection(protection, on: $0) }))
                .toggleStyle(.switch).labelsHidden()
                .disabled(model.extState == nil)
                .help("Turning a protection off asks for Touch ID.")
        }
    }

    // MARK: Rule

    var ruleCard: some View {
        Card(title: "What happens on danger") {
            ForEach(Array(protection.fileRules.enumerated()), id: \.offset) { _, rule in
                VStack(alignment: .leading, spacing: 6) {
                    Text(ruleSentence(rule))
                    FlowList(items: model.policy.labels(rule.allow), color: .green)
                    if !rule.quiet.isEmpty {
                        Text("Refused without asking: " + model.policy.labels(rule.quiet).joined(separator: ", "))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            ForEach(Array(protection.execRules.enumerated()), id: \.offset) { _, r in
                HStack(alignment: .top) {
                    Image(systemName: "hand.raised.fill").foregroundStyle(.red)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(r.message)
                        Text("Blocked · " + (r.programs.map { model.policy.labels($0).joined(separator: ", ") } ?? "any program")
                             + (r.onlyForInstallScripts ? ", when started by an install script" : ""))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Text(modeSentence).font(.callout).foregroundStyle(.secondary)
        }
    }

    func ruleSentence(_ rule: FileRule) -> String {
        let verb = rule.access == .readWrite ? "read or change" : "change"
        if protection.id == "packageScripts" {
            return "Anything started by an npm, pnpm, yarn or bun install script may not touch any file Yikes protects, whatever program it is, and programs you allowed don't count for it."
        }
        if rule.allow.isEmpty { return "Nothing may \(verb) these files without asking you." }
        return "Only these may \(verb) these files. Anything else asks you first:"
    }

    var modeSentence: String {
        if !model.isOn { return "Yikes is off: nothing is checked." }
        if !model.isOn(protection.id) { return "This protection is off: nothing is checked." }
        return "Anything not allowed is paused and asks you first."
    }

    var allowedCard: some View {
        let apps = model.allowedApps(protection.id)
        return Card(title: "Apps you allowed") {
            if apps.isEmpty {
                Text("None. Use \"Always allow\" on a block alert to let an app break this protection's rules.").foregroundStyle(.secondary)
            }
            ForEach(apps, id: \.self) { m in
                HStack {
                    Text(m.label)
                    Text(m.teamID.map { "Team \($0)" } ?? m.binaryPath ?? m.signingID ?? "")
                        .font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("Remove") { model.removeApp(m, protectionID: protection.id) }.controlSize(.small)
                }
            }
        }
    }

    var deniedCard: some View {
        Card(title: "Apps you always deny") {
            ForEach(model.deniedApps(protection.id), id: \.self) { m in
                HStack {
                    Text(m.label)
                    Text(m.teamID.map { "Team \($0)" } ?? m.binaryPath ?? m.signingID ?? "")
                        .font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("Remove") { model.removeDeniedApp(m, protectionID: protection.id) }.controlSize(.small)
                        .help("Touch ID. \(m.label) will be asked about again.")
                }
            }
        }
    }

    var filesCard: some View {
        var seen = Set<PathSpec>()
        let paths = protection.fileRules.flatMap(\.paths).filter { seen.insert($0).inserted }
        return Card(title: "Protected files (\(paths.count))") {
            ForEach(paths.prefix(10), id: \.self) { p in
                VStack(alignment: .leading, spacing: 1) {
                    Text(tilde(p.path) + (p.isPrefix ? "/…" : ""))
                        .font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                    if let risk = p.risk { Text(risk).font(.caption).foregroundStyle(.secondary) }
                }
            }
            if paths.count > 10 {
                Text("and \(paths.count - 10) more").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    // MARK: Accessors

    var accessorsCard: some View {
        let list = model.accessors[protection.id] ?? []
        return Card(title: "Blocked programs") {
            if list.isEmpty {
                Text(model.isOn
                     ? "Nothing yet. Blocks appear here a few seconds after they happen."
                     : "Turn Yikes on to start blocking.")
                    .foregroundStyle(.secondary)
            }
            ForEach(list) { a in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "hand.raised.fill").foregroundStyle(.red).frame(width: 18)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(a.processName).fontWeight(.medium)
                            Text(a.signer).font(.caption).foregroundStyle(.secondary)
                        }
                        Text(a.reason).font(.callout)
                        Text("\(tilde(a.lastFile)) · \(a.count)× · last \(a.lastSeen.formatted(date: .omitted, time: .standard))")
                            .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }
                    Spacer()
                    if model.canAllowApp(processPath: a.processPath, protection: protection) {
                        Button("Always allow") { model.allowApp(processPath: a.processPath, name: a.processName, protectionID: protection.id) }
                            .controlSize(.small)
                    }
                }
                Divider()
            }
        }
    }

}

struct FlowList: View {
    let items: [String]
    let color: Color
    var body: some View {
        if items.isEmpty { EmptyView() } else {
            Text(items.joined(separator: " · "))
                .font(.callout).foregroundStyle(color)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct OverviewDetail: View {
    @ObservedObject var model: AppModel
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Overview").font(.title2.weight(.semibold))
                Card(title: "Protection") {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(model.isOn ? "On" : "Off").font(.title3.weight(.semibold))
                            Text("Turning it off asks for Touch ID.").font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        ProtectionSwitch(model: model)
                    }
                    if let err = model.lastError {
                        Label(err, systemImage: "xmark.octagon.fill").foregroundStyle(.red).font(.callout)
                    }
                }
                if let s = model.status, !s.ready {
                    Card(title: "Setup") { SetupList(model: model, status: s) }
                }

                Card(title: "Recent blocks") {
                    let blocks = model.events.filter { !$0.allowed }.prefix(20)
                    if blocks.isEmpty { Text("None.").foregroundStyle(.secondary) }
                    ForEach(Array(blocks)) { e in
                        Text("\(e.date.formatted(date: .omitted, time: .standard))  \(e.processName) → \(tilde(e.path))")
                            .font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                    }
                }
            }
            .padding(24)
        }
    }
}
