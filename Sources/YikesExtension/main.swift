import Darwin
import EndpointSecurity
import Foundation
import YikesCore

// Yikes Endpoint Security system extension.
//
// Builds the rules from the built-in catalog for every user's home folder and runs two clients:
// - files: subscribes only to the protected paths (inverted target-path muting) and decides each
//   access with YikesCore.Decider.
// - processes: sees every fork, exec and exit, to know which processes descend from a package
//   install script, and decides every exec against the exec rules.
// Reported events are appended as JSON Lines to a log the app tails. The app switches protection on
// and off and adds exceptions over XPC; only the signed Yikes app may connect.

// MARK: State

struct ProcessKey: Hashable {
    let pid: Int32
    let version: Int32
    let protectionID: String
}

struct Snapshot {
    let enabled: Bool
    let policy: Policy
    let index: PathIndex
}

final class Store: @unchecked Sendable {
    private let lock = NSLock()
    private var state = ExtensionState()
    private var snap = Snapshot(enabled: false, policy: Policy(protections: []), index: PathIndex(policy: Policy(protections: [])))
    private var allowedProcesses = Set<ProcessKey>()

    var current: Snapshot {
        lock.lock(); defer { lock.unlock() }
        return snap
    }

    var stateData: Data? {
        lock.lock(); defer { lock.unlock() }
        return try? JSONEncoder().encode(state)
    }

    func load() {
        try? FileManager.default.createDirectory(atPath: YikesIDs.dataDir, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o755])
        if let data = FileManager.default.contents(atPath: YikesIDs.statePath),
           let s = try? JSONDecoder().decode(ExtensionState.self, from: data) {
            lock.lock(); state = s; lock.unlock()
        }
        rebuild()
    }

    /// Applies `change` to the state, saves it and rebuilds the rules.
    func update(_ change: (inout ExtensionState) -> Void) {
        lock.lock()
        change(&state)
        let data = try? JSONEncoder().encode(state)
        lock.unlock()
        if let data {
            FileManager.default.createFile(atPath: YikesIDs.statePath, contents: data,
                                           attributes: [.posixPermissions: 0o644])
        }
        rebuild()
    }

    /// Rules for every user's home folder. Reads app signatures, so not on the event path.
    func rebuild() {
        lock.lock(); let s = state; lock.unlock()
        let policies = homes().map { Catalog(home: $0).policy(allowed: s.allowedApps) }
        let policy = Policy.merged(policies)
        let next = Snapshot(enabled: s.enabled, policy: policy, index: PathIndex(policy: policy))
        lock.lock(); snap = next; lock.unlock()
    }

    func homes() -> [String] {
        let fm = FileManager.default
        let names = (try? fm.contentsOfDirectory(atPath: "/Users")) ?? []
        return names.filter { !$0.hasPrefix(".") && $0 != "Shared" && $0 != "Guest" }
            .map { "/Users/" + $0 }
            .filter { fm.fileExists(atPath: $0 + "/Library") }
    }

    func allowProcess(_ key: ProcessKey) {
        lock.lock(); allowedProcesses.insert(key); lock.unlock()
    }

    func isAllowed(_ key: ProcessKey) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return allowedProcesses.contains(key)
    }

    /// Forgets processes that have exited.
    func pruneProcesses() {
        lock.lock(); defer { lock.unlock() }
        allowedProcesses = allowedProcesses.filter { kill($0.pid, 0) == 0 }
    }
}

// MARK: Event log

final class EventLog: @unchecked Sendable {
    private let queue = DispatchQueue(label: "sh.yikes.es.log")
    private let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return e
    }()

    func write(_ r: NativeEventRecord) {
        queue.async {
            guard var data = try? self.encoder.encode(r) else { return }
            data.append(0x0A)
            let path = YikesIDs.eventLogPath
            let fm = FileManager.default
            if let size = (try? fm.attributesOfItem(atPath: path))?[.size] as? Int, size > 8_000_000 {
                try? fm.removeItem(atPath: path + ".1")
                try? fm.moveItem(atPath: path, toPath: path + ".1")
            }
            if !fm.fileExists(atPath: path) {
                fm.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o644])
            }
            guard let h = FileHandle(forWritingAtPath: path) else { return }
            defer { try? h.close() }
            _ = try? h.seekToEnd()
            try? h.write(contentsOf: data)
        }
    }
}

// MARK: Helpers

func str(_ t: es_string_token_t) -> String {
    guard t.length > 0, let p = t.data else { return "" }
    return String(decoding: UnsafeRawBufferPointer(start: p, count: t.length), as: UTF8.self)
}

func filePath(_ f: UnsafeMutablePointer<es_file_t>) -> String { str(f.pointee.path) }

/// The install script `proc` descends from, if any.
func packageScript(_ m: UnsafePointer<es_message_t>, _ proc: es_process_t) -> PackageScript? {
    // parent_audit_token exists from message version 4.
    let parentVersion = m.pointee.version >= 4 ? audit_token_to_pidversion(proc.parent_audit_token) : nil
    return scripts.script(pid: audit_token_to_pid(proc.audit_token), version: audit_token_to_pidversion(proc.audit_token),
                          ppid: proc.ppid, parentVersion: parentVersion)
}

func signing(_ p: es_process_t) -> SigningInfo {
    let team = str(p.team_id)
    let sid = str(p.signing_id)
    return SigningInfo(signingID: sid.isEmpty ? nil : sid, teamID: team.isEmpty ? nil : team,
                       isPlatform: p.is_platform_binary)
}

func processName(_ pid: pid_t) -> String? {
    var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return nil }
    return (String(cString: buf) as NSString).lastPathComponent
}

func parent(_ pid: pid_t) -> pid_t {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return 0 }
    return pid_t(info.pbi_ppid)
}

func lineage(from ppid: pid_t) -> [String] {
    var out: [String] = []
    var pid = ppid
    while pid > 1, out.count < 5, let name = processName(pid) {
        out.append(name)
        pid = parent(pid)
    }
    return out
}

/// Paths touched by a message and whether it writes. Empty when the event isn't a file event.
func fileTargets(_ m: UnsafePointer<es_message_t>) -> (paths: [String], isWrite: Bool) {
    let ev = m.pointee.event
    switch m.pointee.event_type {
    case ES_EVENT_TYPE_AUTH_OPEN:
        let write = (ev.open.fflag & FWRITE) != 0
        return ([filePath(ev.open.file)], write)
    case ES_EVENT_TYPE_AUTH_CREATE:
        if ev.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
            return ([filePath(ev.create.destination.existing_file)], true)
        }
        let np = ev.create.destination.new_path
        return ([filePath(np.dir) + "/" + str(np.filename)], true)
    case ES_EVENT_TYPE_AUTH_RENAME:
        var paths = [filePath(ev.rename.source)]
        if ev.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
            paths.append(filePath(ev.rename.destination.existing_file))
        } else {
            let np = ev.rename.destination.new_path
            paths.append(filePath(np.dir) + "/" + str(np.filename))
        }
        return (paths, true)
    case ES_EVENT_TYPE_AUTH_UNLINK:
        return ([filePath(ev.unlink.target)], true)
    case ES_EVENT_TYPE_AUTH_TRUNCATE:
        return ([filePath(ev.truncate.target)], true)
    case ES_EVENT_TYPE_AUTH_LINK:
        return ([filePath(ev.link.source), filePath(ev.link.target_dir) + "/" + str(ev.link.target_filename)], true)
    case ES_EVENT_TYPE_AUTH_CLONE:
        return ([filePath(ev.clone.source), filePath(ev.clone.target_dir) + "/" + str(ev.clone.target_name)], true)
    case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
        return ([filePath(ev.exchangedata.file1), filePath(ev.exchangedata.file2)], true)
    default:
        return ([], false)
    }
}

/// The exec event inside the message. Arguments and environment are packed after the event in the
/// message, so es_exec_arg/es_exec_env need this pointer, not a copy of the struct.
func execEvent(_ m: UnsafePointer<es_message_t>) -> UnsafePointer<es_event_exec_t> {
    let offset = MemoryLayout<es_message_t>.offset(of: \.event)!
    return (UnsafeRawPointer(m) + offset).assumingMemoryBound(to: es_event_exec_t.self)
}

/// Environment entries starting with "npm_". Skips the rest without copying it: this runs on every exec.
func npmEnvironment(_ m: UnsafePointer<es_message_t>) -> [String] {
    let exec = execEvent(m)
    var out: [String] = []
    for i in 0..<es_exec_env_count(exec) {
        let t = es_exec_env(exec, i)
        guard t.length > 4, let p = t.data, p[0] == 0x6E, p[1] == 0x70, p[2] == 0x6D, p[3] == 0x5F else { continue }
        out.append(str(t))
    }
    return out
}

func execArgs(_ m: UnsafePointer<es_message_t>) -> [String] {
    let exec = execEvent(m)
    return (0..<es_exec_arg_count(exec)).map { str(es_exec_arg(exec, $0)) }
}

// MARK: Clients

let store = Store()
let log = EventLog()
let scripts = PackageScriptTracker()
/// File events for protected paths.
var client: OpaquePointer?
/// Every fork, exec and exit.
var processClient: OpaquePointer?

func respond(_ c: OpaquePointer, _ m: UnsafePointer<es_message_t>, allow: Bool) {
    if m.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN {
        es_respond_flags_result(c, m, allow ? UInt32.max : 0, false)
    } else {
        es_respond_auth_result(c, m, allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false)
    }
}

func handle(_ c: OpaquePointer, _ m: UnsafePointer<es_message_t>) {
    let snap = store.current
    guard snap.enabled else { respond(c, m, allow: true); return }
    let proc = m.pointee.process.pointee
    let procPath = filePath(proc.executable)
    let sig = signing(proc)
    let pid = audit_token_to_pid(proc.audit_token)
    let pidVersion = audit_token_to_pidversion(proc.audit_token)

    let script = packageScript(m, proc)

    var decision = Decision.pass
    var target = ""
    let (paths, isWrite) = fileTargets(m)
    for p in paths {
        let d = Decider.file(policy: snap.policy, index: snap.index, path: p, isWrite: isWrite,
                             signing: sig, processPath: procPath, script: script)
        if !d.allow { decision = d; target = p; break }
    }
    // The user let this one process through from a block alert.
    if !decision.allow, let id = decision.protectionID,
       store.isAllowed(ProcessKey(pid: pid, version: pidVersion, protectionID: id)) {
        respond(c, m, allow: true)
        return
    }

    respond(c, m, allow: decision.allow)
    guard decision.report else { return }
    log.write(NativeEventRecord(date: Date(), kind: "fileBlocked",
                                protectionID: decision.protectionID, ruleIndex: decision.ruleIndex,
                                path: target, processPath: procPath, pid: pid, pidVersion: pidVersion,
                                isWrite: isWrite, ppid: proc.ppid, args: nil,
                                lineage: lineage(from: proc.ppid), reason: decision.reason))
}

/// Fork, exec and exit for every process. Tracks install scripts even while protection is off, so
/// processes started before it was switched on are still known.
func handleProcess(_ c: OpaquePointer, _ m: UnsafePointer<es_message_t>) {
    let proc = m.pointee.process.pointee
    let pid = audit_token_to_pid(proc.audit_token)
    switch m.pointee.event_type {
    case ES_EVENT_TYPE_NOTIFY_FORK:
        let child = m.pointee.event.fork.child.pointee
        scripts.fork(parentPID: pid, parentVersion: audit_token_to_pidversion(proc.audit_token), parentPPID: proc.ppid,
                     childPID: audit_token_to_pid(child.audit_token),
                     childVersion: audit_token_to_pidversion(child.audit_token))
    case ES_EVENT_TYPE_NOTIFY_EXIT:
        scripts.exit(pid: pid)
    case ES_EVENT_TYPE_AUTH_EXEC:
        handleExec(c, m)
    default:
        break
    }
}

func handleExec(_ c: OpaquePointer, _ m: UnsafePointer<es_message_t>) {
    let proc = m.pointee.process.pointee
    let tproc = m.pointee.event.exec.target.pointee
    let pid = audit_token_to_pid(proc.audit_token)
    // A new install script in the environment, or the one this process already descends from.
    var script = PackageScript(environment: npmEnvironment(m)) ?? packageScript(m, proc)
    // Describes the new image, so it's decided here rather than inherited.
    if script != nil { script!.isPackageManager = PackageManagerArgs.startsPackageManager(execArgs(m)) }

    let snap = store.current
    let decision = snap.enabled
        ? Decider.exec(policy: snap.policy, signing: signing(tproc), script: script, args: execArgs(m))
        : .pass
    // Record before responding, so file events from the new image already see it.
    if decision.allow {
        scripts.exec(pid: pid, newVersion: audit_token_to_pidversion(tproc.audit_token), script: script)
    }
    respond(c, m, allow: decision.allow)
    guard decision.report else { return }
    let target = filePath(tproc.executable)
    log.write(NativeEventRecord(date: Date(), kind: "execBlocked", protectionID: decision.protectionID,
                                ruleIndex: nil, path: target, processPath: target, pid: pid,
                                pidVersion: audit_token_to_pidversion(proc.audit_token), ppid: proc.ppid,
                                args: execArgs(m), lineage: lineage(from: proc.ppid),
                                reason: script.map { "\(decision.reason). Started by \($0.description)." } ?? decision.reason))
}

/// Only deliver file events for protected paths. When protection is off, nothing is delivered.
func applyMuting(_ c: OpaquePointer) {
    es_unmute_all_target_paths(c)
    let snap = store.current
    guard snap.enabled else { return }
    for p in snap.index.watchPrefixes {
        es_mute_path(c, p, ES_MUTE_PATH_TYPE_TARGET_PREFIX)
    }
}

/// Call after the rules or on/off state change.
func reapply() {
    guard let c = client else { return }
    es_clear_cache(c)
    applyMuting(c)
}

// MARK: XPC

final class Control: NSObject, YikesControl, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.exportedInterface = NSXPCInterface(with: YikesControl.self)
        c.exportedObject = self
        c.resume()
        return true
    }

    func getState(reply: @escaping (Data?) -> Void) {
        reply(store.stateData)
    }

    func setEnabled(_ enabled: Bool, reply: @escaping (Bool) -> Void) {
        store.update { $0.enabled = enabled }
        reapply()
        NSLog("Yikes ES: protection \(enabled ? "on" : "off")")
        reply(true)
    }

    func allowApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void) {
        guard let m = try? JSONDecoder().decode(ProcessMatcher.self, from: matcher) else { reply(false); return }
        store.update { s in
            var list = s.allowedApps[protectionID] ?? []
            if !list.contains(m) { list.append(m) }
            s.allowedApps[protectionID] = list
        }
        reapply()
        reply(true)
    }

    func removeApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void) {
        guard let m = try? JSONDecoder().decode(ProcessMatcher.self, from: matcher) else { reply(false); return }
        store.update { s in
            s.allowedApps[protectionID]?.removeAll { $0 == m }
            if s.allowedApps[protectionID]?.isEmpty == true { s.allowedApps[protectionID] = nil }
        }
        reapply()
        reply(true)
    }

    func allowProcess(_ pid: Int32, pidVersion: Int32, protectionID: String, reply: @escaping (Bool) -> Void) {
        store.allowProcess(ProcessKey(pid: pid, version: pidVersion, protectionID: protectionID))
        if let c = client { es_clear_cache(c) }
        reply(true)
    }
}

// MARK: Start

/// Creates a client that never judges this extension's own process.
func newClient(_ handler: @escaping es_handler_block_t) -> OpaquePointer {
    var c: OpaquePointer?
    let result = es_new_client(&c, handler)
    guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let c else {
        NSLog("Yikes ES: es_new_client failed: \(result.rawValue)")
        exit(EXIT_FAILURE)
    }
    var token = audit_token_t()
    var size = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
    let kr = withUnsafeMutablePointer(to: &token) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(size)) {
            task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &size)
        }
    }
    if kr == KERN_SUCCESS { es_mute_process(c, &token) }
    return c
}

func subscribe(_ c: OpaquePointer, _ events: [es_event_type_t]) {
    var events = events
    guard es_subscribe(c, &events, UInt32(events.count)) == ES_RETURN_SUCCESS else {
        NSLog("Yikes ES: es_subscribe failed")
        exit(EXIT_FAILURE)
    }
}

func start() {
    store.load()

    // Process tracking first, so file decisions never miss a fork or exec.
    let pc = newClient { c, m in handleProcess(c, m) }
    processClient = pc
    subscribe(pc, [ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT, ES_EVENT_TYPE_AUTH_EXEC])

    let c = newClient { c, m in handle(c, m) }
    client = c
    es_invert_muting(c, ES_MUTE_INVERSION_TYPE_TARGET_PATH)
    applyMuting(c)
    subscribe(c, [
        ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_CREATE, ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_UNLINK,
        ES_EVENT_TYPE_AUTH_TRUNCATE, ES_EVENT_TYPE_AUTH_LINK, ES_EVENT_TYPE_AUTH_CLONE,
        ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
    ])

    listener.delegate = control
    listener.setConnectionCodeSigningRequirement(YikesIDs.appRequirement)
    listener.resume()

    // Pick up new users and newly installed browsers and editors, and forget exited processes.
    let timer = DispatchSource.makeTimerSource(queue: .global())
    timer.schedule(deadline: .now() + 300, repeating: 300)
    timer.setEventHandler {
        store.rebuild()
        reapply()
        store.pruneProcesses()
        scripts.prune { kill($0, 0) == 0 || errno == EPERM }
    }
    timer.resume()
    keepAlive = timer
    NSLog("Yikes ES: running, protection \(store.current.enabled ? "on" : "off")")
}

let control = Control()
let listener = NSXPCListener(machServiceName: YikesIDs.machServiceName)
var keepAlive: DispatchSourceTimer?
start()
dispatchMain()
