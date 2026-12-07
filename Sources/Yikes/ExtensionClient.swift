import AppKit
import Foundation
import SystemExtensions
import YikesCore

/// Talks to Yikes' Endpoint Security system extension: activation, setup status, XPC control
/// and the event log.
final class ExtensionClient: NSObject {
    private var tail: LogTail?
    private var connection: NSXPCConnection?
    private(set) var lastActivationMessage: String?
    /// Called on the main queue when activation finishes or needs the user.
    var onActivationChange: (() -> Void)?

    // MARK: Setup status

    func status() -> SetupStatus {
        let inApplications = Bundle.main.bundlePath.hasPrefix("/Applications/")
        let embedded = FileManager.default.fileExists(atPath: Bundle.main.bundlePath +
            "/Contents/Library/SystemExtensions/\(YikesIDs.extensionID).systemextension")
        let state = extensionState()
        let running = isRunning()
        let fda = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!
        let loginItems = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!

        var steps = [
            SetupStep(id: "build", title: "Use a signed build of Yikes",
                      detail: "This copy of Yikes doesn't contain the extension. Build it with scripts/build-dev.sh.",
                      done: embedded, action: .none),
            SetupStep(id: "location", title: "Run Yikes from /Applications",
                      detail: "macOS only activates system extensions from apps in /Applications. scripts/build-dev.sh installs it there.",
                      done: inApplications, action: .none),
            SetupStep(id: "activate", title: "Allow the Yikes extension",
                      detail: lastActivationMessage ?? "Approve it in System Settings → General → Login Items & Extensions.",
                      done: state == .enabled, action: state == .waiting ? .openURL(loginItems) : .activateExtension),
            SetupStep(id: "fda", title: "Give the Yikes extension Full Disk Access",
                      detail: "System Settings → Privacy & Security → Full Disk Access → turn on Yikes Endpoint Security.",
                      done: running, action: .openURL(fda)),
        ]
        if !embedded { steps = Array(steps.prefix(1)) }
        return SetupStatus(running: running, steps: steps)
    }

    enum ActivationState { case missing, waiting, enabled }

    func extensionState() -> ActivationState {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/systemextensionsctl")
        p.arguments = ["list"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = Pipe()
        guard (try? p.run()) != nil else { return .missing }
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        let lines = out.split(separator: "\n").filter { $0.contains(YikesIDs.extensionID) }
        if lines.contains(where: { $0.contains("[activated enabled]") }) { return .enabled }
        return lines.isEmpty ? .missing : .waiting
    }

    func isRunning() -> Bool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
        p.arguments = ["-x", YikesIDs.extensionID]
        p.standardOutput = Pipe()
        guard (try? p.run()) != nil else { return false }
        p.waitUntilExit()
        return p.terminationStatus == 0
    }

    // MARK: Activation

    /// Asks macOS to install or update the embedded system extension.
    func activate() {
        let req = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: YikesIDs.extensionID,
                                                             queue: .main)
        req.delegate = self
        OSSystemExtensionManager.shared.submitRequest(req)
    }

    // MARK: Control

    private func proxy(_ onError: @escaping (Error) -> Void) -> YikesControl? {
        if connection == nil {
            let c = NSXPCConnection(machServiceName: YikesIDs.machServiceName, options: .privileged)
            c.remoteObjectInterface = NSXPCInterface(with: YikesControl.self)
            c.setCodeSigningRequirement(YikesIDs.extensionRequirement)
            c.invalidationHandler = { [weak self] in DispatchQueue.main.async { self?.connection = nil } }
            c.interruptionHandler = { [weak self] in DispatchQueue.main.async { self?.connection = nil } }
            c.resume()
            connection = c
        }
        return connection?.remoteObjectProxyWithErrorHandler(onError) as? YikesControl
    }

    /// Nil when the extension isn't reachable.
    func state() async -> ExtensionState? {
        await withCheckedContinuation { cont in
            let once = Once()
            DispatchQueue.global().asyncAfter(deadline: .now() + ExtensionClient.timeout) {
                once.run { cont.resume(returning: nil) }
            }
            let p = proxy { _ in once.run { cont.resume(returning: nil) } }
            guard let p else { once.run { cont.resume(returning: nil) }; return }
            p.getState { data in
                let s = data.flatMap { try? JSONDecoder().decode(ExtensionState.self, from: $0) }
                once.run { cont.resume(returning: s) }
            }
        }
    }

    func setEnabled(_ on: Bool) async -> Bool {
        await call { p, done in p.setEnabled(on, reply: done) }
    }

    func allowApp(_ m: ProcessMatcher, protectionID: String) async -> Bool {
        guard let data = try? JSONEncoder().encode(m) else { return false }
        return await call { p, done in p.allowApp(data, protectionID: protectionID, reply: done) }
    }

    func removeApp(_ m: ProcessMatcher, protectionID: String) async -> Bool {
        guard let data = try? JSONEncoder().encode(m) else { return false }
        return await call { p, done in p.removeApp(data, protectionID: protectionID, reply: done) }
    }

    func allowProcess(pid: Int32, pidVersion: Int32, protectionID: String) async -> Bool {
        await call { p, done in p.allowProcess(pid, pidVersion: pidVersion, protectionID: protectionID, reply: done) }
    }

    /// XPC to a missing or mismatched service can stay silent; don't wait forever.
    static let timeout: TimeInterval = 3

    private func call(_ body: @escaping (YikesControl, @escaping (Bool) -> Void) -> Void) async -> Bool {
        await withCheckedContinuation { cont in
            let once = Once()
            DispatchQueue.global().asyncAfter(deadline: .now() + ExtensionClient.timeout) {
                once.run { cont.resume(returning: false) }
            }
            let p = proxy { _ in once.run { cont.resume(returning: false) } }
            guard let p else { once.run { cont.resume(returning: false) }; return }
            body(p) { ok in once.run { cont.resume(returning: ok) } }
        }
    }

    // MARK: Events

    func startEvents(_ handler: @escaping (SecurityEvent) -> Void) {
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        let t = LogTail(path: YikesIDs.eventLogPath)
        t.start { line in
            guard let data = line.data(using: .utf8),
                  let r = try? dec.decode(NativeEventRecord.self, from: data),
                  let e = r.securityEvent else { return }
            handler(e)
        }
        tail = t
    }
}

/// XPC can call both the reply and the error handler; resume a continuation only once.
final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func run(_ f: () -> Void) {
        lock.lock()
        let first = !done
        done = true
        lock.unlock()
        if first { f() }
    }
}

extension ExtensionClient: OSSystemExtensionRequestDelegate {
    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        lastActivationMessage = "Approve Yikes in System Settings → General → Login Items & Extensions → Endpoint Security Extensions."
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!)
        onActivationChange?()
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        lastActivationMessage = result == .willCompleteAfterReboot ? "Restart your Mac to finish installing the extension." : nil
        onActivationChange?()
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        lastActivationMessage = "macOS refused the extension: \(error.localizedDescription)"
        onActivationChange?()
    }
}
