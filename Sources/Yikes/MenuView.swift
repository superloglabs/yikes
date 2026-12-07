import SwiftUI
import YikesCore

struct MenuView: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let status = model.status, !status.ready { SetupList(model: model, status: status) }
                    if let err = model.lastError {
                        Label(err, systemImage: "xmark.octagon.fill")
                            .foregroundStyle(.red).font(.callout)
                    }
                    activity
                }
                .padding(14)
            }
            .frame(minHeight: 200, idealHeight: 420, maxHeight: 420)
            Divider()
            footer
        }
        .frame(width: 380)
        .onAppear {
            model.unseen = 0
            model.refresh()
        }
    }

    var header: some View {
        HStack(spacing: 10) {
            Image(systemName: model.isOn ? "checkmark.shield.fill" : "shield.slash")
                .font(.title2).foregroundStyle(model.isOn ? .green : .orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("Yikes").font(.headline)
                Text(statusText).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if model.busy { ProgressView().controlSize(.small) }
            ProtectionSwitch(model: model)
        }
        .padding(14)
    }

    var statusText: String {
        if model.isOn { return "Protection is on" }
        if model.extState?.enabled == false { return "Protection is off" }
        return "Not running yet"
    }

    var activity: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("ACTIVITY").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
            let shown = model.events.filter { $0.kind != .fileAudited }.prefix(25)
            if shown.isEmpty {
                Text("Nothing blocked yet.").font(.callout).foregroundStyle(.secondary)
            }
            ForEach(Array(shown)) { e in
                EventRow(model: model, event: e)
            }
        }
    }

    var footer: some View {
        HStack {
            Button("Open Yikes…") {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            }
            Spacer()
            Button("Quit") { NSApp.terminate(nil) }
        }
        .buttonStyle(.borderless)
        .font(.callout)
        .padding(.horizontal, 14).padding(.vertical, 10)
    }
}

/// The one switch. Turning it off asks for Touch ID.
struct ProtectionSwitch: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Toggle("", isOn: Binding(get: { model.isOn }, set: { model.setOn($0) }))
            .toggleStyle(.switch)
            .labelsHidden()
            .disabled(model.busy)
    }
}

struct SetupList: View {
    @ObservedObject var model: AppModel
    let status: SetupStatus

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("SETUP").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
            ForEach(status.steps) { step in
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: step.done ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(step.done ? .green : .secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(step.title).font(.callout)
                        if !step.done {
                            Text(step.detail).font(.caption).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer()
                    if !step.done, step.action != .none {
                        Button(step.action == .activateExtension ? "Allow" : "Open") { model.perform(step.action) }
                            .controlSize(.small)
                    }
                }
            }
        }
    }
}

struct EventRow: View {
    @ObservedObject var model: AppModel
    let event: SecurityEvent

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: event.kind == .fileAudited ? "eye" : "hand.raised.fill")
                .foregroundStyle(event.kind == .fileAudited ? Color.secondary : Color.red)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.callout).lineLimit(2)
                Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer()
        }
    }

    var title: String {
        let file = (event.path as NSString).abbreviatingWithTildeInPath
        switch event.kind {
        case .fileBlocked: return "Blocked \(event.processName) → \(file)"
        case .fileAudited: return "\(event.processName) → \(file)"
        case .execBlocked: return "Blocked \(event.processName) \(event.args ?? "")"
        }
    }

    var subtitle: String {
        let what = model.protection(event.protectionID)?.title ?? event.detail ?? ""
        return "\(what) · \(event.date.formatted(date: .omitted, time: .shortened))"
    }
}
