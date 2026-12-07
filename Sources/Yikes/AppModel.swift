import AppKit
import Foundation
import LocalAuthentication
import YikesCore

@MainActor
final class AppModel: ObservableObject {
    let client = ExtensionClient()
    let catalog = Catalog()

    /// The rules as the extension applies them to this user, including allowed apps.
    @Published private(set) var policy: Policy
    private var pathIndex: PathIndex
    /// Nil when the extension can't be reached.
    @Published private(set) var extState: ExtensionState? {
        didSet {
            if extState?.allowedApps != oldValue?.allowedApps {
                policy = catalog.policy(allowed: extState?.allowedApps ?? [:])
                pathIndex = PathIndex(policy: policy)
            }
        }
    }
    @Published private(set) var status: SetupStatus?
    @Published private(set) var events: [SecurityEvent] = []
    @Published var unseen = 0
    /// Sidebar selection in the main window.
    @Published var selection: String? = "overview"
    @Published var busy = false
    @Published var lastError: String?

    /// Processes seen touching protected files, grouped per protection, process and verdict.
    @Published private(set) var accessors: [String: [Accessor]] = [:]
    @Published private(set) var probeResults: [String: ProbeResult] = [:]
    @Published private(set) var probing: Set<String> = []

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
        let p = catalog.policy()
        policy = p
        pathIndex = PathIndex(policy: p)
        client.onActivationChange = { [weak self] in self?.refresh() }
        client.startEvents { [weak self] e in self?.record(e) }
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
        if e.kind != .execBlocked { observe(e) }
        if e.kind != .fileAudited, e.date > launchDate.addingTimeInterval(-2) { raiseAlert(e) }
        events.insert(e, at: 0)
        if events.count > 200 { events.removeLast(events.count - 200) }
        if e.kind != .fileAudited { unseen += 1 }
    }

    // MARK: Who touched what

    func signing(_ path: String) -> SigningInfo? {
        if let cached = signingCache[path] { return cached }
        let info = CodeSigning.info(at: path)
        signingCache[path] = info
        return info
    }

    private func observe(_ e: SecurityEvent) {
        guard let pid = e.protectionID, let protection = protection(pid) else { return }
        let ri = pathIndex.matches(e.path).first { $0.0 == pid }?.1 ?? 0
        guard ri < protection.fileRules.count else { return }
        let rule = protection.fileRules[ri]
        let sig = signing(e.processPath)
        let verdict = Evaluator.evaluate(rule, signing: sig, processPath: e.processPath)
        let state: Accessor.State = e.kind == .fileBlocked ? .blocked : (verdict.allowed ? .allowed : .wouldBlock)
        let key = "\(e.processPath)|\(state)"
        var list = accessors[pid] ?? []
        if let i = list.firstIndex(where: { $0.id == key }) {
            list[i].count += 1
            list[i].lastSeen = max(list[i].lastSeen, e.date)
            list[i].lastFile = e.path
        } else {
            list.append(Accessor(id: key, processPath: e.processPath, processName: e.processName,
                                 signer: sig?.signerDescription ?? "unknown signature",
                                 state: state, reason: state == .blocked ? "Blocked. " + verdict.reason : verdict.reason,
                                 count: 1, lastSeen: e.date, lastFile: e.path))
        }
        list.sort { $0.lastSeen > $1.lastSeen }
        accessors[pid] = list
    }

    // MARK: Alerts

    /// Allowing an app makes sense for real apps signed by a developer. Never offer it for Apple's
    /// shell tools (cat, cp, curl, …) or unsigned binaries: that's what stealer scripts run as.
    func canAllowApp(processPath: String, protection: Protection?) -> Bool {
        guard let protection, protection.allowsAddingProcesses, let s = signing(processPath) else { return false }
        return s.teamID != nil && !s.isPlatform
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

    func allowAppFromAlert(_ a: BlockAlert) {
        if let pid = a.event.protectionID {
            allowApp(processPath: a.event.processPath, name: a.event.processName, protectionID: pid)
        }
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

    // MARK: Simulated attacks

    private var probeCache: [String: Probe?] = [:]

    func probe(for p: Protection) -> Probe? {
        if let cached = probeCache[p.id] { return cached }
        let probe = Probes.probe(for: p)
        probeCache[p.id] = probe
        return probe
    }

    func runProbe(_ protection: Protection) {
        guard let probe = probe(for: protection), probe.runsInApp, !probing.contains(protection.id) else { return }
        probing.insert(protection.id)
        let id = protection.id
        Task.detached {
            let result = Probes.run(probe)
            await MainActor.run {
                self.probing.remove(id)
                self.probeResults[id] = result
            }
        }
    }
}

struct Accessor: Identifiable, Hashable {
    enum State: String { case allowed, wouldBlock, blocked }
    let id: String
    let processPath: String
    let processName: String
    let signer: String
    let state: State
    let reason: String
    var count: Int
    var lastSeen: Date
    var lastFile: String
}
