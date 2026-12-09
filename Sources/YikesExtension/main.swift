import Darwin
import EndpointSecurity
import Foundation
import SystemConfiguration
import YikesCore

// Yikes Endpoint Security system extension.
//
// Applies the built-in rules (YikesCore.Catalog) that the user hasn't switched off, then the user's
// own decisions (allowed apps and processes). Runs two clients:
// - files: subscribes only to the protected paths (inverted target-path muting) and decides each
//   access with YikesCore.Decider.
// - processes: sees every fork, exec and exit, to know which processes descend from a package
//   install script, and decides every exec against the exec rules.
// Refusals are appended as JSON Lines to a log the app tails. The app changes settings and
// decisions over XPC; only the signed Yikes app may connect.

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
    private var snap = Snapshot(enabled: false, policy: Policy(protections: []),
                                index: PathIndex(policy: Policy(protections: []), homes: []))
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

    /// Home folders `~/` rule paths stand for. Read once at start: Endpoint Security needs real
    /// folder names to deliver only events for protected paths.
    let homes: [String] = {
        let fm = FileManager.default
        let names = (try? fm.contentsOfDirectory(atPath: "/Users")) ?? []
        return names.filter { !$0.hasPrefix(".") && $0 != "Shared" && $0 != "Guest" }
            .map { "/Users/" + $0 }
            .filter { fm.fileExists(atPath: $0 + "/Library") }
    }()

    /// The protections that are on. Called at start and when the user changes a switch.
    func rebuild() {
        lock.lock(); let s = state; lock.unlock()
        let policy = Policy.active(disabled: s.disabledProtections)
        let next = Snapshot(enabled: s.enabled, policy: policy,
                            index: PathIndex(policy: policy, homes: homes))
        lock.lock(); snap = next; lock.unlock()
    }

    /// The user chose to always deny this program for this protection.
    func deniesApp(protectionID: String, signing: SigningInfo, processPath: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return state.deniesApp(protectionID: protectionID, signing: signing, processPath: processPath)
    }

    /// The user allowed this program to break this protection's rules.
    func allowsApp(protectionID: String, signing: SigningInfo, processPath: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return state.allowsApp(protectionID: protectionID, signing: signing, processPath: processPath)
    }

    func allowProcess(_ key: ProcessKey) {
        lock.lock(); allowedProcesses.insert(key); lock.unlock()
    }

    func isAllowed(_ key: ProcessKey) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return allowedProcesses.contains(key)
    }

    /// Forgets a process that exited.
    func forgetProcess(_ pid: Int32) {
        lock.lock(); defer { lock.unlock() }
        allowedProcesses = allowedProcesses.filter { $0.pid != pid }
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

// MARK: Keychain diagnostics (temporary)

// Records how programs touch ~/Library/Keychains, to see whether apps using the keychain can be
// told apart from something copying the file: open flags, memory mappings, locks, copies.
// Only observes. Writes /Library/Application Support/Yikes/keychain-diagnostics.jsonl.

struct KeychainTrace: Encodable {
    let date: Date
    let event: String
    let path: String
    let process: String
    let pid: Int32
    let signingID: String?
    let teamID: String?
    let platform: Bool
    let detail: [String: String]
}

final class TraceLog: @unchecked Sendable {
    private let queue = DispatchQueue(label: "sh.yikes.es.trace")
    private let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = [.sortedKeys]
        return e
    }()
    static let path = YikesIDs.dataDir + "/keychain-diagnostics.jsonl"

    func write(_ t: KeychainTrace) {
        queue.async {
            guard var data = try? self.encoder.encode(t) else { return }
            data.append(0x0A)
            let fm = FileManager.default
            if let size = (try? fm.attributesOfItem(atPath: TraceLog.path))?[.size] as? Int, size > 8_000_000 {
                try? fm.removeItem(atPath: TraceLog.path + ".1")
                try? fm.moveItem(atPath: TraceLog.path, toPath: TraceLog.path + ".1")
            }
            if !fm.fileExists(atPath: TraceLog.path) {
                fm.createFile(atPath: TraceLog.path, contents: nil, attributes: [.posixPermissions: 0o644])
            }
            guard let h = FileHandle(forWritingAtPath: TraceLog.path) else { return }
            defer { try? h.close() }
            _ = try? h.seekToEnd()
            try? h.write(contentsOf: data)
        }
    }
}

let traceLog = TraceLog()

/// Names of the bits set in an open's fflag (kernel FREAD/FWRITE plus O_* flags).
func openFlags(_ f: Int32) -> String {
    let names: [(Int32, String)] = [(FREAD, "FREAD"), (FWRITE, "FWRITE"), (O_NONBLOCK, "O_NONBLOCK"), (O_APPEND, "O_APPEND"),
                                    (O_SHLOCK, "O_SHLOCK"), (O_EXLOCK, "O_EXLOCK"), (O_NOFOLLOW, "O_NOFOLLOW"),
                                    (O_CREAT, "O_CREAT"), (O_TRUNC, "O_TRUNC"), (O_EXCL, "O_EXCL"),
                                    (O_EVTONLY, "O_EVTONLY"), (O_CLOEXEC, "O_CLOEXEC")]
    return names.filter { f & $0.0 != 0 }.map(\.1).joined(separator: "|")
}

func handleTrace(_ m: UnsafePointer<es_message_t>) {
    let proc = m.pointee.process.pointee
    let ev = m.pointee.event
    var event = ""
    var path = ""
    var detail: [String: String] = [:]
    switch m.pointee.event_type {
    case ES_EVENT_TYPE_NOTIFY_OPEN:
        event = "open"; path = filePath(ev.open.file)
        detail = ["flags": openFlags(ev.open.fflag), "fflag": String(ev.open.fflag, radix: 16)]
    case ES_EVENT_TYPE_NOTIFY_CLOSE:
        event = "close"; path = filePath(ev.close.target)
        detail = ["modified": String(ev.close.modified)]
    case ES_EVENT_TYPE_NOTIFY_MMAP:
        event = "mmap"; path = filePath(ev.mmap.source)
        detail = ["protection": String(ev.mmap.protection), "flags": String(ev.mmap.flags, radix: 16),
                  "shared": String(ev.mmap.flags & MAP_SHARED != 0), "offset": String(ev.mmap.file_pos)]
    case ES_EVENT_TYPE_NOTIFY_FCNTL:
        event = "fcntl"; path = filePath(ev.fcntl.target)
        let names: [Int32: String] = [F_GETLK: "F_GETLK", F_SETLK: "F_SETLK", F_SETLKW: "F_SETLKW", F_NOCACHE: "F_NOCACHE",
                                      F_FULLFSYNC: "F_FULLFSYNC", F_RDADVISE: "F_RDADVISE", F_GETPATH: "F_GETPATH",
                                      F_SETFL: "F_SETFL", F_GETFL: "F_GETFL", F_SETFD: "F_SETFD"]
        detail = ["cmd": names[ev.fcntl.cmd] ?? String(ev.fcntl.cmd)]
    case ES_EVENT_TYPE_NOTIFY_COPYFILE:
        event = "copyfile"; path = filePath(ev.copyfile.source)
        if let t = ev.copyfile.target_file { detail["to"] = filePath(t) }
    case ES_EVENT_TYPE_NOTIFY_CLONE:
        event = "clone"; path = filePath(ev.clone.source)
        detail["to"] = filePath(ev.clone.target_dir) + "/" + str(ev.clone.target_name)
    default:
        return
    }
    let sig = signing(proc)
    traceLog.write(KeychainTrace(date: Date(), event: event, path: path, process: filePath(proc.executable),
                                 pid: audit_token_to_pid(proc.audit_token), signingID: sig.signingID,
                                 teamID: sig.teamID, platform: sig.isPlatform, detail: detail))
}

// MARK: Helpers

func str(_ t: es_string_token_t) -> String {
    guard t.length > 0, let p = t.data else { return "" }
    return String(decoding: UnsafeRawBufferPointer(start: p, count: t.length), as: UTF8.self)
}

func filePath(_ f: UnsafeMutablePointer<es_file_t>) -> String { str(f.pointee.path) }

/// Notarization answers, per code hash: checking reads the signature from disk.
final class NotarizationCache: @unchecked Sendable {
    private let lock = NSLock()
    private var answers: [String: Bool] = [:]

    func isNotarized(path: String, cdhash: String) -> Bool {
        lock.lock()
        if let a = answers[cdhash] { lock.unlock(); return a }
        lock.unlock()
        let a = CodeSigning.isNotarized(path: path)
        lock.lock(); answers[cdhash] = a; lock.unlock()
        return a
    }
}

let notarization = NotarizationCache()

func cdhash(_ p: es_process_t) -> String {
    withUnsafeBytes(of: p.cdhash) { $0.map { String(format: "%02x", $0) }.joined() }
}

/// Notarization check for `proc`, run only if a rule asks.
func notarizationCheck(_ proc: es_process_t) -> @Sendable () -> Bool {
    let path = filePath(proc.executable)
    let hash = cdhash(proc)
    return { notarization.isNotarized(path: path, cdhash: hash) }
}

/// What Yikes knows about `proc` beyond its signature (install script, approved command, …).
func marks(_ m: UnsafePointer<es_message_t>, _ proc: es_process_t) -> ProcessMarks {
    // parent_audit_token exists from message version 4.
    let parentVersion = m.pointee.version >= 4 ? audit_token_to_pidversion(proc.parent_audit_token) : nil
    return tracker.marks(pid: audit_token_to_pid(proc.audit_token), version: audit_token_to_pidversion(proc.audit_token),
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

/// Path of the program macOS holds responsible for `proc`, usually the app it came from.
/// Message version 4+.
func responsiblePath(_ m: UnsafePointer<es_message_t>, _ proc: es_process_t) -> String? {
    guard m.pointee.version >= 4 else { return nil }
    let pid = audit_token_to_pid(proc.responsible_audit_token)
    guard pid > 0, pid != audit_token_to_pid(proc.audit_token) else { return nil }
    var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return nil }
    return String(cString: buf)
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
        // Listing a protected folder (rg, ls, Finder) only shows file names; opening the files
        // inside is still checked. Changes to the folder come as create, rename and unlink.
        if !write, (ev.open.file.pointee.stat.st_mode & S_IFMT) == S_IFDIR { return ([], false) }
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

/// Environment entries whose names start with one of `names`. Skips the rest without copying it:
/// this runs on every exec.
func environment(_ m: UnsafePointer<es_message_t>, _ names: [[UInt8]]) -> [String] {
    let exec = execEvent(m)
    var out: [String] = []
    for i in 0..<es_exec_env_count(exec) {
        let t = es_exec_env(exec, i)
        guard let p = t.data else { continue }
        let bytes = UnsafeBufferPointer(start: UnsafeRawPointer(p).assumingMemoryBound(to: UInt8.self), count: t.length)
        if names.contains(where: { n in n.count <= bytes.count && zip(n, bytes).allSatisfy { $0 == $1 } }) {
            out.append(str(t))
        }
    }
    return out
}

/// The script being run, for `#!` scripts (brew and pyenv are bash scripts). Message version 2+.
func execScript(_ m: UnsafePointer<es_message_t>) -> String? {
    guard m.pointee.version >= 2, let f = execEvent(m).pointee.script else { return nil }
    return filePath(f)
}

/// Working directory of the program about to run. Message version 3+.
func execCwd(_ m: UnsafePointer<es_message_t>) -> String {
    guard m.pointee.version >= 3 else { return "/" }
    return filePath(execEvent(m).pointee.cwd)
}

func execArgs(_ m: UnsafePointer<es_message_t>) -> [String] {
    let exec = execEvent(m)
    return (0..<es_exec_arg_count(exec)).map { str(es_exec_arg(exec, $0)) }
}

// MARK: Clients

let store = Store()
let log = EventLog()
let tracker = ProcessTracker(parentOf: { parent($0) })
/// Environment names the exec handler reads, as bytes for a quick prefix check.
let envNames = ProcessMarks.envNames(Policy.builtIn).map { Array($0.utf8) }
/// File events for protected paths.
var client: OpaquePointer?
/// Every fork, exec and exit.
var processClient: OpaquePointer?
/// Temporary keychain diagnostics.
var traceClient: OpaquePointer?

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
    let facts = ProcessFacts(signing: sig, path: procPath, marks: marks(m, proc), isNotarized: notarizationCheck(proc))

    var decision = Decision.pass
    var target = ""
    let (paths, isWrite) = fileTargets(m)
    for p in paths {
        let d = Decider.file(policy: snap.policy, index: snap.index, path: p, isWrite: isWrite, process: facts)
        if !d.allow { decision = d; target = p; break }
    }
    guard !decision.allow, let id = decision.protectionID else { respond(c, m, allow: true); return }
    let key = ProcessKey(pid: pid, version: pidVersion, protectionID: id)
    // "Deny forever": refused without asking, whatever else applies.
    let denied = store.deniesApp(protectionID: id, signing: sig, processPath: procPath)
    // The user's own decisions: this process until it quits, or this app always.
    if !denied, decision.userDecisionsApply,
       store.isAllowed(key) || store.allowsApp(protectionID: id, signing: sig, processPath: procPath) {
        respond(c, m, allow: true)
        return
    }

    let record = NativeEventRecord(date: Date(), kind: "fileBlocked",
                                   protectionID: decision.protectionID, ruleIndex: decision.ruleIndex,
                                   path: target, processPath: procPath, pid: pid, pidVersion: pidVersion,
                                   isWrite: isWrite, ppid: proc.ppid, args: nil,
                                   lineage: lineage(from: proc.ppid), reason: denied ? "You chose to always deny this" : decision.reason,
                                   risk: decision.risk, quiet: decision.report && !denied ? nil : true,
                                   responsiblePath: responsiblePath(m, proc))
    refuse(c, m, record: record, key: key, uid: audit_token_to_euid(proc.audit_token),
           ask: decision.report && !denied)
}

/// Fork, exec and exit for every process. Tracks install scripts even while protection is off, so
/// processes started before it was switched on are still known.
func handleProcess(_ c: OpaquePointer, _ m: UnsafePointer<es_message_t>) {
    let proc = m.pointee.process.pointee
    let pid = audit_token_to_pid(proc.audit_token)
    switch m.pointee.event_type {
    case ES_EVENT_TYPE_NOTIFY_FORK:
        let child = m.pointee.event.fork.child.pointee
        tracker.fork(parentPID: pid, parentVersion: audit_token_to_pidversion(proc.audit_token), parentPPID: proc.ppid,
                     childPID: audit_token_to_pid(child.audit_token),
                     childVersion: audit_token_to_pidversion(child.audit_token))
    case ES_EVENT_TYPE_NOTIFY_EXIT:
        tracker.exit(pid: pid)
        store.forgetProcess(pid)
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
    let snap = store.current
    let args = execArgs(m)
    let targetPath = filePath(tproc.executable)

    // Marks of the new program: from its environment and arguments, plus what it inherits.
    let callerMarks = marks(m, proc)
    var newMarks = ProcessMarks.forExec(policy: snap.policy, env: environment(m, envNames), args: args,
                                        programPath: execScript(m) ?? targetPath, inherited: callerMarks)
    let caller = ProcessFacts(signing: signing(proc), path: filePath(proc.executable), marks: callerMarks,
                              isNotarized: notarizationCheck(proc))
    newMarks.launcher = ProcessMarks.launcher(target: signing(tproc), args: args, caller: caller)
    let target = ProcessFacts(signing: signing(tproc), path: targetPath, marks: newMarks, isNotarized: notarizationCheck(tproc))

    let decision = snap.enabled
        ? Decider.exec(policy: snap.policy, target: target, caller: caller,
                       context: { ExecContext(args: args, cwd: execCwd(m)) })
        : .pass
    // Record before allowing, so file events from the new image already see the marks.
    let recordExec = { tracker.exec(pid: pid, newVersion: audit_token_to_pidversion(tproc.audit_token), marks: newMarks) }
    guard !decision.allow, let id = decision.protectionID else {
        recordExec()
        respond(c, m, allow: true)
        return
    }

    let pidVersion = audit_token_to_pidversion(proc.audit_token)
    let denied = store.deniesApp(protectionID: id, signing: target.signing ?? signing(tproc), processPath: targetPath)
    var record = NativeEventRecord(date: Date(), kind: "execBlocked", protectionID: decision.protectionID,
                                   ruleIndex: nil, path: targetPath, processPath: targetPath, pid: pid,
                                   pidVersion: pidVersion, ppid: proc.ppid, args: args,
                                   lineage: lineage(from: proc.ppid), reason: denied ? "You chose to always deny this" : decision.reason,
                                   quiet: denied ? true : nil, responsiblePath: responsiblePath(m, proc))
    record.caller = NativeEventRecord.CallerInfo(caller)
    refuse(c, m, record: record, key: ProcessKey(pid: pid, version: pidVersion, protectionID: id),
           uid: audit_token_to_euid(proc.audit_token), ask: !denied,
           beforeAllow: recordExec)
}

// MARK: Asking the user

/// Apps that answer questions, and the questions in flight.
final class Prompts: @unchecked Sendable {
    private let lock = NSLock()
    private var apps: [NSXPCConnection] = []
    /// Per process and protection. Later blocks from the same process wait for the same answer.
    private var pending: [ProcessKey: [(Bool?) -> Void]] = [:]
    private var lastLaunch: [uid_t: Date] = [:]

    func register(_ c: NSXPCConnection) {
        lock.lock(); defer { lock.unlock() }
        if !apps.contains(where: { $0 === c }) { apps.append(c) }
    }

    func unregister(_ c: NSXPCConnection) {
        lock.lock(); apps.removeAll { $0 === c }; lock.unlock()
    }

    /// The Yikes app of the user who runs the process. Root processes ask the user at the screen.
    func app(for uid: uid_t) -> NSXPCConnection? {
        let user = uid == 0 ? consoleUser() : uid
        lock.lock(); defer { lock.unlock() }
        return apps.first { $0.effectiveUserIdentifier == user }
    }

    func isPending(_ key: ProcessKey) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return pending[key] != nil
    }

    /// Asks the user about `request`. If their Yikes app isn't connected, starts it and waits for
    /// it. `done` gets the answer, or nil if nobody could be asked.
    func ask(_ request: PromptRequest, key: ProcessKey, uid: uid_t, done: @escaping (Bool?) -> Void) {
        lock.lock()
        if pending[key] != nil {
            pending[key]!.append(done)
            lock.unlock()
            return
        }
        pending[key] = [done]
        lock.unlock()

        let once = Once()
        let finish: (Bool?) -> Void = { allow in
            once.run {
                self.lock.lock()
                let waiters = self.pending.removeValue(forKey: key) ?? []
                self.lock.unlock()
                waiters.forEach { $0(allow) }
            }
        }
        withApp(uid: uid) { app in
            guard let app, let data = try? Prompts.encoder.encode(request) else { finish(nil); return }
            let proxy = app.remoteObjectProxyWithErrorHandler { _ in finish(nil) } as? YikesPrompter
            guard let proxy else { finish(nil); return }
            proxy.ask(data) { finish($0) }
        }
    }

    /// Calls `body` with the user's app, starting it first if needed (waits up to 30 seconds).
    private func withApp(uid: uid_t, attempt: Int = 0, _ body: @escaping (NSXPCConnection?) -> Void) {
        if let app = app(for: uid) { body(app); return }
        if attempt == 0 { launchApp(uid: uid == 0 ? consoleUser() : uid) }
        guard attempt < 60 else { body(nil); return }
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) {
            self.withApp(uid: uid, attempt: attempt + 1, body)
        }
    }

    /// Opens the Yikes app in the user's session, in the background. At most every 30 seconds.
    private func launchApp(uid: uid_t) {
        guard uid != 0 else { return }
        lock.lock()
        if let last = lastLaunch[uid], Date().timeIntervalSince(last) < 30 { lock.unlock(); return }
        lastLaunch[uid] = Date()
        lock.unlock()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = ["asuser", String(uid), "/usr/bin/open", "-g", "-b", YikesIDs.appID]
        try? p.run()
    }

    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return e
    }()
}

/// The user at the screen (0 at the login window).
func consoleUser() -> uid_t {
    var uid: uid_t = 0
    _ = SCDynamicStoreCopyConsoleUser(nil, &uid, nil)
    return uid
}

let prompts = Prompts()

/// When the process started. With the pid, identifies it before Yikes signals it later, so a
/// reused pid is never hit.
func startTime(_ pid: pid_t) -> (UInt64, UInt64)? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
    return (info.pbi_start_tvsec, info.pbi_start_tvusec)
}

func signal(_ pid: pid_t, startedAt start: (UInt64, UInt64)?, _ sig: Int32) {
    guard let start, let now = startTime(pid), now == start else { return }
    kill(pid, sig)
}

/// A refusal: pause the process and ask the user, with no time limit. Allow resumes it; Deny
/// (or nobody to ask) kills it, since it already has the file open or the program loaded.
/// Refused at once, without asking, when `ask` is false (quiet refusals, "Deny forever").
/// `beforeAllow` runs before macOS is told to allow.
func refuse(_ c: OpaquePointer, _ m: UnsafePointer<es_message_t>, record: NativeEventRecord,
            key: ProcessKey, uid: uid_t, ask: Bool, beforeAllow: @escaping () -> Void = {}) {
    guard ask, let start = startTime(key.pid) else {
        respond(c, m, allow: false)
        log.write(record)
        return
    }
    // Already paused for an earlier block: the pending answer covers this one too.
    if prompts.isPending(key) { beforeAllow(); respond(c, m, allow: true); return }

    var askedRecord = record
    askedRecord.prompted = true
    // Stop first, then allow: the call completes, and the process stops before it runs again.
    kill(key.pid, SIGSTOP)
    beforeAllow()
    respond(c, m, allow: true)
    prompts.ask(PromptRequest(record: askedRecord), key: key, uid: uid) { allow in
        if allow == true {
            store.allowProcess(key)
            signal(key.pid, startedAt: start, SIGCONT)
            var allowedRecord = askedRecord
            allowedRecord.allowed = true
            log.write(allowedRecord)
        } else {
            signal(key.pid, startedAt: start, SIGKILL)
            // Nobody was asked: an alert when the app next shows up. Denied: history only.
            log.write(allow == nil ? record : askedRecord)
        }
    }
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
        c.remoteObjectInterface = NSXPCInterface(with: YikesPrompter.self)
        c.invalidationHandler = { [weak c] in if let c { prompts.unregister(c) } }
        c.interruptionHandler = { [weak c] in if let c { prompts.unregister(c) } }
        c.resume()
        return true
    }

    func registerForPrompts(reply: @escaping (Bool) -> Void) {
        guard let c = NSXPCConnection.current() else { reply(false); return }
        prompts.register(c)
        reply(true)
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

    func setProtection(_ id: String, enabled: Bool, reply: @escaping (Bool) -> Void) {
        guard Policy.builtIn.protection(id) != nil else { reply(false); return }
        store.update { s in
            s.disabledProtections.removeAll { $0 == id }
            if !enabled { s.disabledProtections.append(id) }
        }
        reapply()
        NSLog("Yikes ES: \(id) \(enabled ? "on" : "off")")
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

    func denyApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void) {
        guard let m = try? JSONDecoder().decode(ProcessMatcher.self, from: matcher) else { reply(false); return }
        store.update { s in
            var list = s.deniedApps[protectionID] ?? []
            if !list.contains(m) { list.append(m) }
            s.deniedApps[protectionID] = list
        }
        reply(true)
    }

    func removeDeniedApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void) {
        guard let m = try? JSONDecoder().decode(ProcessMatcher.self, from: matcher) else { reply(false); return }
        store.update { s in
            s.deniedApps[protectionID]?.removeAll { $0 == m }
            if s.deniedApps[protectionID]?.isEmpty == true { s.deniedApps[protectionID] = nil }
        }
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

    // Temporary: how programs touch the keychain files (see "Keychain diagnostics").
    let tc = newClient { _, m in handleTrace(m) }
    traceClient = tc
    es_invert_muting(tc, ES_MUTE_INVERSION_TYPE_TARGET_PATH)
    for home in store.homes { es_mute_path(tc, home + "/Library/Keychains", ES_MUTE_PATH_TYPE_TARGET_PREFIX) }
    subscribe(tc, [ES_EVENT_TYPE_NOTIFY_OPEN, ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_MMAP,
                   ES_EVENT_TYPE_NOTIFY_FCNTL, ES_EVENT_TYPE_NOTIFY_COPYFILE, ES_EVENT_TYPE_NOTIFY_CLONE])

    listener.delegate = control
    listener.setConnectionCodeSigningRequirement(YikesIDs.appRequirement)
    listener.resume()

    NSLog("Yikes ES: running, protection \(store.current.enabled ? "on" : "off")")
}

let control = Control()
let listener = NSXPCListener(machServiceName: YikesIDs.machServiceName)
start()
dispatchMain()
