import Foundation

/// The install-time package script (npm, pnpm, yarn, bun) a process was started by.
///
/// Package managers run lifecycle scripts with `npm_lifecycle_event` and friends in the environment.
/// The first process started with one of the install events below is marked, and everything it forks
/// or execs inherits the mark, even if it clears its environment or is reparented.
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

    /// Events package managers run while installing. `npm run`, `npm test` and `npm publish` scripts
    /// are not included: those are started by the user, and release scripts legitimately publish.
    public static let installEvents: Set<String> = [
        "preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare",
        "prepublish", "dependencies",
    ]

    /// Reads the variables package managers set for lifecycle scripts. `environment` holds
    /// "NAME=value" entries; only ones starting with "npm_" matter.
    public init?(environment: [String]) {
        var vars: [Substring: Substring] = [:]
        for entry in environment where entry.hasPrefix("npm_") {
            guard let eq = entry.firstIndex(of: "=") else { continue }
            vars[entry[..<eq]] = entry[entry.index(after: eq)...]
        }
        guard let event = vars["npm_lifecycle_event"], PackageScript.installEvents.contains(String(event)) else {
            return nil
        }
        self.event = String(event)
        self.package = vars["npm_package_name"].flatMap { $0.isEmpty ? nil : String($0) }
        // "npm/10.8.2 node/v22.11.0 darwin arm64 workspaces/false" -> "npm"
        self.manager = vars["npm_config_user_agent"]
            .flatMap { $0.split(separator: "/").first }
            .flatMap { $0.isEmpty ? nil : String($0) }
    }

    /// "the postinstall script of left-pad (npm)"
    public var description: String {
        var s = "the \(event) script of \(package ?? "a package")"
        if let manager { s += " (\(manager))" }
        return s
    }
}

/// Which running processes descend from a package install script. Fed by fork, exec and exit
/// events; queried on file and exec events. Thread-safe.
public final class PackageScriptTracker: @unchecked Sendable {
    struct Entry {
        let version: Int32
        let script: PackageScript
    }

    private let lock = NSLock()
    private var entries: [Int32: Entry] = [:]

    public init() {}

    /// The script that started process `pid`/`version`. Falls back to the parent: a fork can reach a
    /// file event before its fork event has been handled, and children inherit the mark anyway.
    /// `parentVersion`, when known, makes sure the parent isn't a reused pid.
    public func script(pid: Int32, version: Int32, ppid: Int32, parentVersion: Int32? = nil) -> PackageScript? {
        lock.lock(); defer { lock.unlock() }
        if let e = entries[pid], e.version == version { return e.script }
        if ppid > 1, let e = entries[ppid], parentVersion == nil || e.version == parentVersion { return e.script }
        return nil
    }

    public func fork(parentPID: Int32, parentVersion: Int32, parentPPID: Int32, childPID: Int32, childVersion: Int32) {
        guard let s = script(pid: parentPID, version: parentVersion, ppid: parentPPID) else { return }
        lock.lock(); entries[childPID] = Entry(version: childVersion, script: s); lock.unlock()
    }

    /// Records the process image `pid` is about to run. A new install script in the environment
    /// replaces an inherited one, so the alert names the nearest package.
    public func exec(pid: Int32, newVersion: Int32, script: PackageScript?) {
        lock.lock(); defer { lock.unlock() }
        if let script {
            entries[pid] = Entry(version: newVersion, script: script)
        } else {
            entries[pid] = nil
        }
    }

    public func exit(pid: Int32) {
        lock.lock(); entries[pid] = nil; lock.unlock()
    }

    /// Forgets processes that have exited without an exit event reaching us.
    public func prune(isAlive: (Int32) -> Bool) {
        lock.lock(); defer { lock.unlock() }
        entries = entries.filter { isAlive($0.key) }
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
