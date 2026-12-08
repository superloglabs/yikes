import AppKit
import Foundation
import LocalAuthentication
import ServiceManagement
import YikesCore

@MainActor
final class AppModel: ObservableObject {
    let client = ExtensionClient()

    /// Every built-in protection, on or off.
    let policy = Policy.builtIn
    /// Nil when the extension can't be reached.
    @Published private(set) var extState: ExtensionState?
    @Published private(set) var status: SetupStatus?
    @Published private(set) var events: [SecurityEvent] = []
    @Published var unseen = 0
    /// Sidebar selection in the main window.
    @Published var selection: String? = "overview"
    @Published var busy = false
    @Published var lastError: String?

    /// Programs blocked from protected files, grouped per protection and program.
    @Published private(set) var accessors: [String: [Accessor]] = [:]

    /// Set by the window/menu so the model can bring the main window forward.
    var showMainWindow: (() -> Void)?

    /// Blocks waiting for the user, oldest first. The first one is on screen.
    @Published private(set) var alerts: [BlockAlert] = []
    private lazy var alertPanel = AlertPanel(model: self)
    /// Events older than this are history replayed from the log, not new blocks.
    private let launchDate = Date()
    /// The user switched protection on before the extension was running; finish once it is.
    private var enableWhenReachable = false

    private var signingCache: [String: SigningInfo?] = [:]
    private var timer: Timer?

    init() {
        client.onActivationChange = { [weak self] in self?.refresh() }
        client.startEvents { [weak self] e in self?.record(e) }
        // Install the extension this app carries if macOS runs another build (after an update).
        if Bundle.main.bundlePath.hasPrefix("/Applications/") { client.activate() }
        // Start at login, so questions don't wait for the app to be launched.
        if SMAppService.mainApp.status != .enabled { try? SMAppService.mainApp.register() }
        client.onPrompt = { [weak self] r, reply in
            guard let self else { reply(false); return }
            self.ask(r, reply: reply)
        }
        refresh()
        DispatchQueue.main.async { Snapshot.runIfRequested(model: self) }
        timer = Timer.scheduledTimer(withTimeInterval: 10, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    // MARK: Status

    /// Protection is on and the extension is enforcing it.
    var isOn: Bool { extState?.enabled == true && status?.running == true }

    func refresh() {
        let client = self.client
        Task {
            let status = await Task.detached { client.status() }.value
            self.status = status
            let state = status.running ? await client.state() : nil
            self.extState = state
            if state != nil { await client.registerForPrompts() }
            if enableWhenReachable, let state {
                enableWhenReachable = false
                if !state.enabled { await setEnabled(true) }
            }
        }
    }

    func protection(_ id: String?) -> Protection? {
        guard let id else { return nil }
        return policy.protections.first { $0.id == id }
    }

    func allowedApps(_ protectionID: String) -> [ProcessMatcher] {
        extState?.allowedApps[protectionID] ?? []
    }

    func deniedApps(_ protectionID: String) -> [ProcessMatcher] {
        extState?.deniedApps[protectionID] ?? []
    }

    // MARK: On / off

    /// On is instant. Off needs Touch ID, so a script clicking the menu can't switch Yikes off.
    func setOn(_ on: Bool) {
        Task {
            if on {
                if status?.running == true, extState != nil {
                    await setEnabled(true)
                } else {
                    enableWhenReachable = true
                    client.activate()
                }
            } else {
                guard await authenticate("turn off protection") else { return }
                await setEnabled(false)
            }
        }
    }

    func isOn(_ protectionID: String) -> Bool {
        !(extState?.disabledProtections.contains(protectionID) ?? false)
    }

    /// One protection. Like the master switch: on is instant, off needs Touch ID.
    func setProtection(_ p: Protection, on: Bool) {
        Task {
            if !on { guard await authenticate("turn off \(p.title)") else { return } }
            if !(await client.setProtection(p.id, enabled: on)) { lastError = "Couldn't reach the Yikes extension." }
            refresh()
        }
    }

    private func setEnabled(_ on: Bool) async {
        busy = true
        defer { busy = false }
        if await client.setEnabled(on) {
            lastError = nil
        } else {
            lastError = "Couldn't reach the Yikes extension."
        }
        refresh()
    }

    // MARK: Exceptions

    /// Always allow the app at `processPath` for this protection.
    func allowApp(processPath: String, name: String, protectionID: String) {
        Task {
            guard await authenticate("always allow \(name)") else { return }
            let m = CodeSigning.matcher(forProcessAt: processPath, label: name)
            if !(await client.allowApp(m, protectionID: protectionID)) {
                lastError = "Couldn't reach the Yikes extension."
            }
            refresh()
        }
    }

    /// Let this one running process through until it exits.
    func allowProcess(_ e: SecurityEvent) {
        guard let id = e.protectionID, let v = e.pidVersion else { return }
        Task {
            guard await authenticate("allow \(e.processName) (pid \(e.pid)) until it quits") else { return }
            if !(await client.allowProcess(pid: e.pid, pidVersion: v, protectionID: id)) {
                lastError = "Couldn't reach the Yikes extension."
            }
        }
    }

    /// Removing an exception makes protection stricter, so it doesn't ask for Touch ID.
    /// Making protection stricter needs no Touch ID.
    func denyApp(processPath: String, name: String, protectionID: String) {
        Task {
            let m = CodeSigning.denyMatcher(forProcessAt: processPath, label: name)
            if !(await client.denyApp(m, protectionID: protectionID)) { lastError = "Couldn't reach the Yikes extension." }
            refresh()
        }
    }

    /// Removing a denial loosens protection: Touch ID.
    func removeDeniedApp(_ m: ProcessMatcher, protectionID: String) {
        Task {
            guard await authenticate("stop always denying \(m.label)") else { return }
            _ = await client.removeDeniedApp(m, protectionID: protectionID)
            refresh()
        }
    }

    func removeApp(_ m: ProcessMatcher, protectionID: String) {
        Task {
            _ = await client.removeApp(m, protectionID: protectionID)
            refresh()
        }
    }

    /// Touch ID, or the login password on Macs without it.
    private func authenticate(_ reason: String) async -> Bool {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
            lastError = err?.localizedDescription ?? "Touch ID isn't available."
            return false
        }
        do {
            return try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }

    func perform(_ action: SetupStep.Action) {
        switch action {
        case .openURL(let url): NSWorkspace.shared.open(url)
        case .activateExtension: client.activate()
        case .none: break
        }
    }

    // MARK: Events

    private func record(_ e: SecurityEvent) {
        if e.kind != .execBlocked, !e.allowed { observe(e) }
        // A block the user was asked about has already been on screen; quiet ones are history only.
        if !e.prompted, !e.quiet, e.date > launchDate.addingTimeInterval(-2) { raiseAlert(e) }
        events.insert(e, at: 0)
        if events.count > 200 { events.removeLast(events.count - 200) }
        if !e.quiet, !e.allowed { unseen += 1 }
    }

    // MARK: Blocked programs

    func signing(_ path: String) -> SigningInfo? {
        if let cached = signingCache[path] { return cached }
        let info = CodeSigning.info(at: path)
        signingCache[path] = info
        return info
    }

    private func observe(_ e: SecurityEvent) {
        guard let pid = e.protectionID, protection(pid) != nil else { return }
        let sig = signing(e.processPath)
        let key = e.processPath
        var list = accessors[pid] ?? []
        if let i = list.firstIndex(where: { $0.id == key }) {
            list[i].count += 1
            list[i].lastSeen = max(list[i].lastSeen, e.date)
            list[i].lastFile = e.path
        } else {
            list.append(Accessor(id: key, processPath: e.processPath, processName: e.processName,
                                 signer: sig?.signerDescription ?? "unknown signature",
                                 reason: e.detail ?? "Blocked by Yikes",
                                 count: 1, lastSeen: e.date, lastFile: e.path))
        }
        list.sort { $0.lastSeen > $1.lastSeen }
        accessors[pid] = list
    }

    // MARK: Alerts

    /// "Always allow" is offered for apps signed by a developer and for Homebrew programs. Never for
    /// Apple's own tools or other unsigned programs (that's what stealer scripts run as), never for
    /// install scripts, and never where the protection rules it out (shell & git config).
    func canAllowApp(processPath: String, protection: Protection?) -> Bool {
        guard let protection, protection.alwaysAllowOffered, protection.id != "packageScripts",
              let s = signing(processPath) else { return false }
        if s.teamID != nil && !s.isPlatform { return true }
        return CodeSigning.isHomebrewProgram(processPath)
    }

    /// Allowing one of these allows every script it runs.
    func isInterpreter(_ processPath: String) -> Bool {
        let name = (processPath as NSString).lastPathComponent
        return ["node", "python", "python3", "ruby", "java", "perl", "php", "bun", "deno"].contains { name == $0 || name.hasPrefix($0 + "3.") }
    }

    /// Only a process that is still running can be let through.
    func canAllowProcess(_ e: SecurityEvent) -> Bool {
        guard e.kind == .fileBlocked, e.pidVersion != nil, e.pid > 1 else { return false }
        return kill(e.pid, 0) == 0 || errno == EPERM
    }

    private func raiseAlert(_ e: SecurityEvent) {
        let protection = protection(e.protectionID)
        if let i = alerts.firstIndex(where: { $0.event.processPath == e.processPath && $0.event.protectionID == e.protectionID }) {
            alerts[i].count += 1
            alerts[i].event = e
            alertPanel.show()
            return
        }
        let sig = signing(e.processPath)
        let reason = e.detail ?? (e.kind == .execBlocked ? "Matches a known install-lure pattern" : "Blocked by Yikes")
        alerts.append(BlockAlert(event: e, protection: protection, signing: sig, reason: reason,
                                 canAllowApp: canAllowApp(processPath: e.processPath, protection: protection)))
        alertPanel.show()
    }

    func dismissAlert() {
        if !alerts.isEmpty { alerts.removeFirst() }
        if alerts.isEmpty { alertPanel.hide() } else { alertPanel.show() }
    }

    // MARK: Questions

    /// Shows the extension's question ahead of plain alerts, after earlier questions.
    private func ask(_ r: PromptRequest, reply: @escaping (Bool) -> Void) {
        guard let e = r.record.securityEvent else { reply(false); return }
        let protection = protection(e.protectionID)
        let a = BlockAlert(event: e, protection: protection, signing: signing(e.processPath),
                           reason: e.detail ?? "Blocked by Yikes",
                           canAllowApp: canAllowApp(processPath: e.processPath, protection: protection),
                           prompt: PromptInfo(reply: reply))
        let i = alerts.firstIndex { $0.prompt == nil } ?? alerts.count
        alerts.insert(a, at: i)
        alertPanel.show()
    }

    enum Answer { case deny, denyForever, allowOnce, allowForever }

    /// Denying needs nothing. Allowing needs Touch ID, like the other ways of letting something through.
    func answer(_ a: BlockAlert, _ answer: Answer) {
        let e = a.event
        switch answer {
        case .deny:
            removeAlert(a.id, answer: false)
        case .denyForever:
            if let id = e.protectionID { denyApp(processPath: e.processPath, name: e.processName, protectionID: id) }
            removeAlert(a.id, answer: false)
        case .allowOnce, .allowForever:
            let what = e.kind == .execBlocked ? "run" : "access \((e.path as NSString).lastPathComponent)"
            let forever = answer == .allowForever && a.canAllowApp
            Task {
                guard await authenticate("\(forever ? "always allow" : "allow") \(e.processName) to \(what)") else { return }
                if forever, let id = e.protectionID {
                    let m = CodeSigning.matcher(forProcessAt: e.processPath, label: e.processName)
                    if !(await self.client.allowApp(m, protectionID: id)) { self.lastError = "Couldn't reach the Yikes extension." }
                    self.refresh()
                }
                self.removeAlert(a.id, answer: true)
            }
        }
    }

    private func removeAlert(_ id: UUID, answer: Bool) {
        guard let i = alerts.firstIndex(where: { $0.id == id }) else { return }
        alerts[i].prompt?.reply(answer)
        alerts.remove(at: i)
        if alerts.isEmpty { alertPanel.hide() } else { alertPanel.show() }
    }

    func allowAppFromAlert(_ a: BlockAlert) {
        if let pid = a.event.protectionID {
            allowApp(processPath: a.event.processPath, name: a.event.processName, protectionID: pid)
        }
        dismissAlert()
    }

    func denyFromAlert(_ a: BlockAlert) {
        if let id = a.event.protectionID { denyApp(processPath: a.event.processPath, name: a.event.processName, protectionID: id) }
        dismissAlert()
    }

    func allowProcessFromAlert(_ a: BlockAlert) {
        allowProcess(a.event)
        dismissAlert()
    }

    func openFromAlert(_ a: BlockAlert) {
        selection = a.event.protectionID ?? "overview"
        NSApp.activate(ignoringOtherApps: true)
        showMainWindow?()
        dismissAlert()
    }
}

/// A program Yikes blocked from a protection's files.
struct Accessor: Identifiable, Hashable {
    let id: String
    let processPath: String
    let processName: String
    let signer: String
    let reason: String
    var count: Int
    var lastSeen: Date
    var lastFile: String
}
