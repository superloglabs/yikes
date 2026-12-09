import Darwin
import Foundation

// What Yikes knows about a running process beyond its signature: whether a package install script
// started it, whether an approved command (`brew upgrade`) started it, whether it was started with
// an option that makes it run other code, and whether Yikes' own app started it as a test.

/// The install-time package script (npm, pnpm, yarn, bun) a process was started by.
public struct PackageScript: Hashable, Sendable {
    /// Lifecycle event, e.g. "postinstall".
    public let event: String
    /// Package whose script it is, e.g. "left-pad".
    public let package: String?
    /// Package manager, e.g. "npm".
    public let manager: String?
    /// The process is itself a package manager (e.g. an install script running `npm install`).
    /// Describes the current process image, not the script.
    public var isPackageManager = false

    public init(event: String, package: String?, manager: String?, isPackageManager: Bool = false) {
        self.event = event
        self.package = package
        self.manager = manager
        self.isPackageManager = isPackageManager
    }

    /// Reads the variables package managers set for lifecycle scripts. `environment` holds
    /// "NAME=value" entries. `events` are the install events (rules.yaml, general).
    public init?(environment: [String], events: Set<String> = Policy.builtIn.general.installScriptEvents) {
        let vars = Env(environment)
        guard let event = vars["npm_lifecycle_event"], events.contains(event) else { return nil }
        self.event = event
        self.package = vars["npm_package_name"].flatMap { $0.isEmpty ? nil : $0 }
        // "npm/10.8.2 node/v22.11.0 darwin arm64 workspaces/false" -> "npm"
        self.manager = vars["npm_config_user_agent"]
            .flatMap { $0.split(separator: "/").first.map(String.init) }
            .flatMap { $0.isEmpty ? nil : $0 }
    }

    /// "the postinstall script of left-pad (npm)"
    public var description: String {
        var s = "the \(event) script of \(package ?? "a package")"
        if let manager { s += " (\(manager))" }
        return s
    }
}

public struct ProcessMarks: Hashable, Sendable {
    /// Started by a package install script. Inherited.
    public var script: PackageScript?
    /// Approved commands it descends from, e.g. "approved_brew". Inherited.
    public var approvals: Set<String> = []
    /// Started with an option that makes it run other code, e.g. "ELECTRON_RUN_AS_NODE". Not inherited
    /// across exec: the option belongs to that one program start.
    public var injection: String?
    /// This program start is a package manager (npm, pnpm, yarn, bun), judged by the file that
    /// runs, not by argv[0]. Not inherited across exec: what npm starts is not npm.
    public var packageManager = false
    /// A shell started with `-c <command>`: who started it and the command. Kept while the shell
    /// hands over in place (macOS's /bin/sh runs /bin/bash, which runs the last command in place);
    /// not inherited by forks. Lets `unless: parent` see through `sh -c "security …"`.
    public var launcher: Launcher?

    public struct Launcher: Hashable, Sendable {
        public let signing: SigningInfo?
        public let path: String
        public let command: String

        public init(signing: SigningInfo?, path: String, command: String) {
            self.signing = signing
            self.path = path
            self.command = command
        }

        /// The program the command starts with ("security" for `security find-generic-password …`).
        public var commandProgram: String? {
            command.split(whereSeparator: { $0 == " " || $0 == "\t" }).first
                .map { (String($0) as NSString).lastPathComponent }
        }
    }

    public init(script: PackageScript? = nil, approvals: Set<String> = [], injection: String? = nil,
                packageManager: Bool = false, launcher: Launcher? = nil) {
        self.packageManager = packageManager
        self.script = script
        self.approvals = approvals
        self.injection = injection
        self.launcher = launcher
    }

    public var isEmpty: Bool {
        script == nil && approvals.isEmpty && injection == nil && !packageManager && launcher == nil
    }

    static let shells: Set<String> = ["com.apple.sh", "com.apple.bash", "com.apple.zsh", "com.apple.dash"]

    static func isShell(_ s: SigningInfo?) -> Bool {
        guard let s, s.isPlatform, let id = s.signingID else { return false }
        return shells.contains(id)
    }

    /// The launcher of a program about to start: for a shell handed over in place by a shell
    /// that has one, the same; for a shell started with `-c <command>` by a program without an
    /// install-script or code-injection mark, that program and the command.
    public static func launcher(target: SigningInfo?, args: [String], caller: ProcessFacts) -> Launcher? {
        guard isShell(target) else { return nil }
        if isShell(caller.signing), let l = caller.marks.launcher { return l }
        // `-c`, or short options together (`-lc`, `-ec`).
        let isC: (String) -> Bool = { a in
            a.hasPrefix("-") && !a.hasPrefix("--") && a.contains("c") && a.dropFirst().allSatisfy(\.isLetter)
        }
        guard caller.marks.script == nil, caller.marks.injection == nil,
              let i = args.dropFirst().firstIndex(where: isC), i + 1 < args.count else { return nil }
        // Agent commands can be long; the start is what's checked and logged.
        return Launcher(signing: caller.signing, path: caller.path, command: String(args[i + 1].prefix(1024)))
    }

    /// "script: the postinstall script of x (npm); approvals: approved_brew; injection: …", for logs.
    public var summary: String {
        var parts: [String] = []
        if let script { parts.append("script: \(script.description)") }
        if !approvals.isEmpty { parts.append("approvals: \(approvals.sorted().joined(separator: ", "))") }
        if let injection { parts.append("injection: \(injection)") }
        if packageManager { parts.append("package manager") }
        if let launcher { parts.append("shell started by \(launcher.path): \(launcher.command.prefix(200))") }
        return parts.joined(separator: "; ")
    }

    /// Environment variable names (or prefixes ending in `_`) the extension must read at exec.
    public static func envNames(_ policy: Policy) -> [String] {
        var names = ["npm_"] + policy.general.injectionEnv + Array(policy.general.injectionEnvContains.keys)
        names += policy.approvedCommands.compactMap(\.allowedEnvPrefix)
        names += policy.approvedCommands.flatMap { $0.refuseEnv + Array($0.envPaths.keys) }
        return names
    }

    /// The marks of a program about to start.
    /// - env: "NAME=value" entries (at least those named by `envNames`)
    /// - args: its argv
    /// - programPath: the script being run (for `#!` scripts) or the executable
    /// - inherited: the marks of the process starting it
    public static func forExec(policy: Policy, env: [String], args: [String], programPath: String,
                               inherited: ProcessMarks) -> ProcessMarks {
        var m = ProcessMarks()
        let vars = Env(env)

        // A new install script further down replaces an inherited one, so alerts name the nearest package.
        m.script = PackageScript(environment: env, events: policy.general.installScriptEvents) ?? inherited.script
        if m.script != nil { m.script!.isPackageManager = PackageManagerArgs.startsPackageManager(args) }

        m.approvals = inherited.approvals
        for c in policy.approvedCommands where approves(c, env: vars, args: args, programPath: programPath) {
            m.approvals.insert(c.name)
        }

        m.injection = injection(policy.general, env: vars, args: args)
        m.packageManager = PackageManagerArgs.isPackageManagerStart(programPath: programPath, args: args)
        return m
    }

    static func injection(_ g: GeneralRules, env: Env, args: [String]) -> String? {
        for name in g.injectionEnv {
            if let v = env[name], !v.isEmpty { return name }
        }
        for (name, needles) in g.injectionEnvContains {
            if let v = env[name], needles.contains(where: { v.contains($0) }) {
                return name
            }
        }
        for a in args.dropFirst() {
            if g.injectionArgs.contains(where: { fnmatch($0, a, 0) == 0 }) { return a }
        }
        return nil
    }

    /// Whether this program start is an approved command: the right program, an approved
    /// subcommand (when the command lists any), no refused arguments, only allowed variables with
    /// the given prefix, none of the refused variables, and path lists inside the allowed folders.
    static func approves(_ c: ApprovedCommand, env: Env, args: [String], programPath: String) -> Bool {
        guard c.programs.contains(where: { Evaluator.pathMatches($0.binaryPath, programPath) }) else { return false }
        for key in env.names where c.refuseEnv.contains(where: { $0.hasSuffix("_") ? key.hasPrefix($0) : key == $0 }) {
            return false
        }
        for (key, patterns) in c.envPaths {
            guard let value = env[key] else { continue }
            for entry in value.split(separator: ":") where !patterns.contains(where: { Evaluator.pathMatches($0, String(entry)) }) {
                return false
            }
        }
        // argv is [interpreter, interpreter flags…, script, arguments…] for a script.
        let name = (programPath as NSString).lastPathComponent
        let start = (args.firstIndex { ($0 as NSString).lastPathComponent == name } ?? 0) + 1
        let rest = args.count > start ? Array(args[start...]) : []
        var operands = rest.filter { !$0.hasPrefix("-") }
        if !c.subcommands.isEmpty {
            guard let first = operands.first, c.subcommands.contains(first) else { return false }
            operands.removeFirst()
        }
        for a in operands {
            for kind in c.refuseArgs {
                switch kind {
                case "url" where a.contains("://"): return false
                case "file_path" where a.contains("/") || a.hasSuffix(".rb"): return false
                case "tap_formula" where a.split(separator: "/").count == 3: return false
                default: continue
                }
            }
        }
        if let prefix = c.allowedEnvPrefix {
            for key in env.names where key.hasPrefix(prefix) && !c.allowedEnv.contains(key) { return false }
        }
        return true
    }
}

/// "NAME=value" entries as a lookup.
struct Env {
    private var vars: [String: String] = [:]

    init(_ entries: [String]) {
        for e in entries {
            guard let eq = e.firstIndex(of: "=") else { continue }
            vars[String(e[..<eq])] = String(e[e.index(after: eq)...])
        }
    }

    subscript(_ name: String) -> String? { vars[name] }
    var names: Dictionary<String, String>.Keys { vars.keys }
}

/// Marks of running processes. Fed by fork, exec and exit events; queried on file and exec
/// events. Thread-safe.
public final class ProcessTracker: @unchecked Sendable {
    struct Entry {
        let version: Int32
        let marks: ProcessMarks
    }

    private let lock = NSLock()
    private var entries: [Int32: Entry] = [:]
    /// Parent pid of a running process (0 if unknown). Used to look past forks whose fork event
    /// hasn't been handled yet.
    private let parentOf: @Sendable (Int32) -> Int32

    public init(parentOf: @escaping @Sendable (Int32) -> Int32 = { _ in 0 }) {
        self.parentOf = parentOf
    }

    /// How far up `marks` looks for a known ancestor.
    static let maxAncestors = 16

    /// The marks of process `pid`/`version`. Falls back to the nearest known ancestor: forks can
    /// reach a file event before their fork events have been handled (pyenv-rehash writes from
    /// `$( ( … ) )`, two forks deep, right away), and children inherit the marks anyway. Install
    /// scripts and approvals pass down through every fork and exec, so the nearest known ancestor
    /// has the right ones. `parentVersion`, when known, makes sure the parent isn't a reused pid.
    public func marks(pid: Int32, version: Int32, ppid: Int32, parentVersion: Int32? = nil) -> ProcessMarks {
        lock.lock()
        if let e = entries[pid], e.version == version { lock.unlock(); return e.marks }
        if ppid > 1, let e = entries[ppid], parentVersion == nil || e.version == parentVersion {
            lock.unlock()
            var m = e.marks
            m.injection = nil
            m.launcher = nil
            return m
        }
        lock.unlock()
        // Further up. Ancestors of a running process are running, so their pids aren't reused.
        var p = ppid > 1 ? parentOf(ppid) : 0
        for _ in 0..<Self.maxAncestors where p > 1 {
            lock.lock()
            let e = entries[p]
            lock.unlock()
            if let e {
                // Only what always passes down; the rest belongs to that one program start.
                return ProcessMarks(script: e.marks.script.map { s in var s = s; s.isPackageManager = false; return s },
                                    approvals: e.marks.approvals)
            }
            p = parentOf(p)
        }
        return ProcessMarks()
    }

    /// A fork runs the same program, so it gets the same marks.
    public func fork(parentPID: Int32, parentVersion: Int32, parentPPID: Int32, childPID: Int32, childVersion: Int32) {
        var m = marks(pid: parentPID, version: parentVersion, ppid: parentPPID)
        // The launcher covers the shell's own command only, not what it forks.
        m.launcher = nil
        guard !m.isEmpty else { return }
        lock.lock(); entries[childPID] = Entry(version: childVersion, marks: m); lock.unlock()
    }

    /// Records the marks of the program `pid` is about to run.
    public func exec(pid: Int32, newVersion: Int32, marks: ProcessMarks) {
        lock.lock(); defer { lock.unlock() }
        entries[pid] = marks.isEmpty ? nil : Entry(version: newVersion, marks: marks)
    }

    public func exit(pid: Int32) {
        lock.lock(); entries[pid] = nil; lock.unlock()
    }

    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        return entries.count
    }
}

/// Recognises package manager invocations in an argv, however they're started:
/// `npm publish`, `node /…/npm-cli.js publish`, `/usr/bin/env node /…/bin/pnpm publish`,
/// `node .yarn/releases/yarn-4.5.0.cjs npm publish`, `bun publish`.
public enum PackageManagerArgs {
    static let executables: Set<String> = [
        "npm", "npm-cli.js", "npx", "npx-cli.js", "pnpm", "pnpm.cjs", "pnpm.js", "pnpx",
        "yarn", "yarn.js", "yarn.cjs", "bun", "bunx",
    ]

    static func isPackageManager(_ arg: String) -> Bool {
        let name = (arg as NSString).lastPathComponent
        if executables.contains(name) { return true }
        // Yarn Berry checks its release into the repo: .yarn/releases/yarn-4.5.0.cjs
        return name.hasPrefix("yarn-") && (name.hasSuffix(".cjs") || name.hasSuffix(".js"))
    }

    /// Whether this exec runs a package manager: its own binary or script (`…/pnpm`,
    /// `…/npm/bin/npm-cli.js` via its shebang), or node running its script (`node …/npm-cli.js`).
    /// Uses the real program path, so `exec -a npm` doesn't count.
    ///
    /// Left out: Yarn releases checked into a repository (`.yarn/releases/yarn-4.5.0.cjs`), since
    /// the repository supplies that file, and bun except for its package commands, since
    /// `bun file.js` runs any script in the same process.
    public static func isPackageManagerStart(programPath: String, args: [String]) -> Bool {
        let name = (programPath as NSString).lastPathComponent
        if name == "bun" {
            guard let i = args.firstIndex(where: { ($0 as NSString).lastPathComponent == "bun" }),
                  let sub = args[(i + 1)...].first(where: { !$0.hasPrefix("-") }) else { return false }
            return bunPackageCommands.contains(sub)
        }
        if packageManagerFiles.contains(name) { return true }
        guard name == "node" || name.hasPrefix("node2") || name.hasPrefix("node1") else { return false }
        // The script is the first argument after node's own flags.
        guard let script = args.dropFirst().first(where: { !$0.hasPrefix("-") }) else { return false }
        return packageManagerFiles.contains((script as NSString).lastPathComponent)
    }

    static let packageManagerFiles: Set<String> = [
        "npm", "npm-cli.js", "npx", "npx-cli.js", "pnpm", "pnpm.cjs", "pnpm.js", "pnpx",
        "yarn", "yarn.js", "yarn.cjs",
    ]
    static let bunPackageCommands: Set<String> = [
        "install", "i", "add", "a", "remove", "rm", "update", "outdated", "publish", "pm", "link",
        "unlink", "audit", "info",
    ]

    /// Whether `args` starts a package manager: `npm …`, `node /…/npm-cli.js …` or
    /// `/usr/bin/env node /…/bin/npm …`.
    public static func startsPackageManager(_ args: [String]) -> Bool {
        args.prefix(3).contains(where: isPackageManager)
    }

    /// Whether `args` runs a package manager with one of `commands` anywhere after it. Matching any
    /// later argument (not just the first) means flags like `--loglevel silent` can't hide the command.
    public static func runs(_ commands: [String], in args: [String]) -> Bool {
        guard let i = args.firstIndex(where: isPackageManager) else { return false }
        return args[(i + 1)...].contains { commands.contains($0) }
    }
}
