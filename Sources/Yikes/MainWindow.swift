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
                            .badge(Text(p.enforcement.label))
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
        case "devSecrets": return "SSH & cloud keys"
        case "agentConfig": return "AI agent config"
        case "lures": return "Install lures"
        default: return p.title
        }
    }

    static func icon(_ id: String) -> String {
        switch id {
        case "lures": return "terminal"
        case "browsers": return "globe"
        case "keychain": return "key"
        case "devSecrets": return "lock.doc"
        case "wallets": return "bitcoinsign.circle"
        case "dotfiles": return "doc.text"
        case "agentConfig": return "sparkles"
        case "launchAgents": return "arrow.clockwise.circle"
        case "toolchain": return "hammer"
        default: return "shield"
        }
    }
}

struct EnforcementBadge: View {
    let e: Enforcement
    var selected = false
    var body: some View {
        Text(e.label)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(selected ? Color.white.opacity(0.25) : color.opacity(0.18), in: Capsule())
            .foregroundStyle(selected ? Color.white : color)
            .fixedSize()
    }
    var color: Color {
        switch e {
        case .off: return .secondary
        case .audit: return .blue
        case .enforce: return .green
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
                if protection.allowsAddingProcesses { allowedCard }
                tryCard
                if !protection.fileRules.isEmpty { accessorsCard }
            }
            .padding(24)
        }
    }

    var header: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                Text(protection.title).font(.title2.weight(.semibold))
                Text(protection.summary).foregroundStyle(.secondary)
            }
            Spacer()
            EnforcementBadge(e: model.isOn ? protection.enforcement : .off)
        }
    }

    // MARK: Rule

    var ruleCard: some View {
        Card(title: "What happens on danger") {
            ForEach(Array(protection.fileRules.enumerated()), id: \.offset) { _, rule in
                VStack(alignment: .leading, spacing: 6) {
                    Text(ruleSentence(rule))
                    FlowList(items: rule.processes.map(\.label), color: rule.kind == .onlyAllowed ? .green : .red)
                }
            }
            ForEach(Array(protection.execRules.enumerated()), id: \.offset) { _, r in
                HStack(alignment: .top) {
                    Image(systemName: "hand.raised.fill").foregroundStyle(.red)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(r.message)
                        Text("Blocked · " +
                             r.platformSigningIDs.map { $0.replacingOccurrences(of: "com.apple.", with: "") }.joined(separator: ", "))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Text(modeSentence).font(.callout).foregroundStyle(.secondary)
        }
    }

    func ruleSentence(_ rule: FileRule) -> String {
        let verb = rule.access == .readWrite ? "read or change" : "change"
        switch rule.kind {
        case .onlyAllowed:
            return rule.processes.isEmpty
                ? "Nothing may \(verb) these files. Every access is refused."
                : "Only these may \(verb) these files. Anything else is refused with \"Operation not permitted\":"
        case .denied:
            return "These tools are refused when they try to \(verb) these files. Stealer scripts use them because they're on every Mac:"
        }
    }

    var modeSentence: String {
        if !model.isOn { return "Yikes is off: nothing is checked." }
        switch protection.enforcement {
        case .off: return "Off: nothing is checked."
        case .audit: return "Watch: nothing is refused. Every access is recorded below."
        case .enforce: return "Block: refused accesses fail with \"Operation not permitted\", appear below, and Yikes shows an alert."
        }
    }

    var allowedCard: some View {
        let apps = model.allowedApps(protection.id)
        return Card(title: "Apps you allowed") {
            if apps.isEmpty {
                Text("None. Use \"Always allow\" on a block alert to add one.").foregroundStyle(.secondary)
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

    var filesCard: some View {
        let paths = protection.fileRules.flatMap(\.paths)
        return Card(title: "Protected files (\(paths.count))") {
            ForEach(paths.prefix(10), id: \.self) { p in
                Text(Probes.tilde(p.path) + (p.isPrefix ? "/…" : ""))
                    .font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
            }
            if paths.count > 10 {
                Text("and \(paths.count - 10) more").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    // MARK: Simulated attack

    var tryCard: some View {
        Card(title: "Simulate an attack") {
            if let probe = model.probe(for: protection) {
                Text(probe.description).fixedSize(horizontal: false, vertical: true)
                Text(probe.command)
                    .font(.callout.monospaced()).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                    .background(.black.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                HStack {
                    if probe.runsInApp {
                        Button(model.probing.contains(protection.id) ? "Running…" : "Run it") { model.runProbe(protection) }
                            .disabled(model.probing.contains(protection.id))
                        if let r = model.probeResults[protection.id] { resultView(r) }
                    } else {
                        Button("Copy command") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(probe.command, forType: .string)
                        }
                        Text("Then check \"Who touched these files\" below.").font(.caption).foregroundStyle(.secondary)
                    }
                }
            } else {
                Text("Nothing on this Mac to test against.").foregroundStyle(.secondary)
            }
        }
    }

    func resultView(_ r: ProbeResult) -> some View {
        HStack(spacing: 6) {
            Image(systemName: r.blocked ? "checkmark.shield.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(r.blocked ? .green : .orange)
            VStack(alignment: .leading, spacing: 1) {
                Text(r.blocked ? "Blocked" : "Not blocked").fontWeight(.semibold)
                Text(r.blocked ? (r.output.isEmpty ? "Refused before it ran." : r.output)
                     : (!model.isOn ? "Yikes is off." : protection.enforcement == .audit ? "This protection only records it." : "It went through."))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(2)
            }
        }
    }

    // MARK: Accessors

    var accessorsCard: some View {
        let list = model.accessors[protection.id] ?? []
        return Card(title: "Who touched these files") {
            if list.isEmpty {
                Text(model.isOn
                     ? "Nothing yet. Accesses appear here a few seconds after they happen."
                     : "Turn Yikes on to start recording.")
                    .foregroundStyle(.secondary)
            }
            ForEach(list) { a in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: icon(a.state)).foregroundStyle(color(a.state)).frame(width: 18)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(a.processName).fontWeight(.medium)
                            Text(a.signer).font(.caption).foregroundStyle(.secondary)
                        }
                        Text(a.reason).font(.callout)
                        Text("\(Probes.tilde(a.lastFile)) · \(a.count)× · last \(a.lastSeen.formatted(date: .omitted, time: .standard))")
                            .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }
                    Spacer()
                    if a.state != .allowed, model.canAllowApp(processPath: a.processPath, protection: protection) {
                        Button("Always allow") { model.allowApp(processPath: a.processPath, name: a.processName, protectionID: protection.id) }
                            .controlSize(.small)
                    }
                }
                Divider()
            }
        }
    }

    func icon(_ s: Accessor.State) -> String {
        switch s {
        case .allowed: return "checkmark.circle.fill"
        case .wouldBlock: return "eye.trianglebadge.exclamationmark.fill"
        case .blocked: return "hand.raised.fill"
        }
    }

    func color(_ s: Accessor.State) -> Color {
        switch s {
        case .allowed: return .green
        case .wouldBlock: return .orange
        case .blocked: return .red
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
                    let blocks = model.events.filter { $0.kind != .fileAudited }.prefix(20)
                    if blocks.isEmpty { Text("None.").foregroundStyle(.secondary) }
                    ForEach(Array(blocks)) { e in
                        Text("\(e.date.formatted(date: .omitted, time: .standard))  \(e.processName) → \(Probes.tilde(e.path))")
                            .font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                    }
                }
            }
            .padding(24)
        }
    }
}
