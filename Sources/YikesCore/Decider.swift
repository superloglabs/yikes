import Darwin
import Foundation

/// Decisions for the Endpoint Security extension. Pure functions over the policy, so they can
/// be tested without the kernel.

/// What an exec condition can look at.
public struct ExecContext {
    public var args: [String]
    /// Working directory, for relative paths in the arguments.
    public var cwd: String
    /// Whether the file at a path has the named extended attribute.
    public var hasXattr: (String, String) -> Bool

    public init(args: [String], cwd: String = "/", hasXattr: @escaping (String, String) -> Bool = ExecContext.fileHasXattr) {
        self.args = args
        self.cwd = cwd
        self.hasXattr = hasXattr
    }

    public static func fileHasXattr(_ path: String, _ name: String) -> Bool {
        getxattr(path, name, nil, 0, 0, XATTR_NOFOLLOW) >= 0
    }
}

extension ArgCondition {
    public func matches(_ ctx: ExecContext) -> Bool {
        let args = ctx.args
        switch self {
        case .anyArgContains(let subs):
            return args.contains { a in subs.contains { a.contains($0) } }
        case .anyArgEquals(let values):
            return args.dropFirst().contains { values.contains($0) }
        case .anyArgStartsWith(let prefixes):
            return args.dropFirst().contains { a in prefixes.contains { a.hasPrefix($0) } }
        case .argsStart(let prefix):
            return Array(args.dropFirst().prefix(prefix.count)) == prefix
        case .all(let cs):
            return cs.allSatisfy { $0.matches(ctx) }
        case .any(let cs):
            return cs.contains { $0.matches(ctx) }
        case .flagContains(let prefix, let chars):
            return args.contains { a in a.hasPrefix(prefix) && chars.contains { a.contains($0) } }
        case .packageManagerCommand(let commands):
            return PackageManagerArgs.runs(commands, in: args)
        case .targetFileHasXattr(let name):
            // The files named in the arguments: everything that isn't a flag or the attribute name.
            return args.dropFirst().contains { a in
                guard !a.hasPrefix("-"), a != name else { return false }
                let path = a.hasPrefix("/") ? a : (ctx.cwd as NSString).appendingPathComponent(a)
                return ctx.hasXattr(path, name)
            }
        }
    }
}

/// Matches file paths against the policy's protected paths (glob(3)-style `*` within a component).
public struct PathIndex: Sendable {
    public struct Match: Equatable, Sendable {
        public let protectionID: String
        public let ruleIndex: Int
        public let pathIndex: Int
    }

    struct Entry: Sendable {
        let match: Match
        let components: [String]
        let isPrefix: Bool
    }

    let entries: [Entry]

    /// `homes` are the home folders `~/` paths expand to.
    public init(policy: Policy, homes: [String]) {
        var e: [Entry] = []
        for p in policy.protections {
            for (i, rule) in p.fileRules.enumerated() {
                for (j, spec) in rule.paths.enumerated() {
                    for path in spec.expanded(homes: homes) {
                        e.append(Entry(match: Match(protectionID: p.id, ruleIndex: i, pathIndex: j),
                                       components: PathIndex.split(path), isPrefix: spec.isPrefix))
                    }
                }
            }
        }
        entries = e
    }

    static func split(_ p: String) -> [String] { p.split(separator: "/").map(String.init) }

    /// Rules whose paths cover `path`, in policy order, one per rule.
    public func matches(_ path: String) -> [Match] {
        let comps = PathIndex.split(path)
        var out: [Match] = []
        for e in entries {
            if e.isPrefix ? comps.count < e.components.count : comps.count != e.components.count { continue }
            var ok = true
            for (pat, c) in zip(e.components, comps) where fnmatch(pat, c, 0) != 0 {
                ok = false
                break
            }
            if ok, !out.contains(where: { $0.protectionID == e.match.protectionID && $0.ruleIndex == e.match.ruleIndex }) {
                out.append(e.match)
            }
        }
        return out
    }

    /// Literal directory prefixes to subscribe to (everything before the first wildcard).
    /// A native client mutes all other targets so it only sees events for protected paths.
    public var watchPrefixes: [String] {
        var out = Set<String>()
        for e in entries {
            var lit: [String] = []
            for c in e.components {
                if c.contains("*") || c.contains("?") || c.contains("[") { break }
                lit.append(c)
            }
            out.insert("/" + lit.joined(separator: "/"))
        }
        return out.sorted()
    }
}

public struct Decision: Equatable, Sendable {
    public let allow: Bool
    /// Whether the refusal is logged as a block and alerted or asked about. Quiet refusals aren't.
    public let report: Bool
    public let protectionID: String?
    public let ruleIndex: Int?
    public let reason: String
    /// What an attacker gets from the file. Shown to the user.
    public var risk: String? = nil
    /// The user's own decisions (allowed apps and processes) may let this through. False for
    /// install scripts and processes started with a code-injection option.
    public var userDecisionsApply = true

    public static let pass = Decision(allow: true, report: false, protectionID: nil, ruleIndex: nil, reason: "")
}

public enum Decider {
    /// Decide a file access. `isWrite` covers opening for writing, create, rename, unlink, truncate, link, clone.
    public static func file(policy: Policy, index: PathIndex, path: String, isWrite: Bool,
                            process: ProcessFacts) -> Decision {
        let name = (process.path as NSString).lastPathComponent
        let verb = isWrite ? "change" : "read"
        for m in index.matches(path) {
            guard let p = policy.protection(m.protectionID), m.ruleIndex < p.fileRules.count else { continue }
            let rule = p.fileRules[m.ruleIndex]
            if rule.access == .writeOnly && !isWrite { continue }
            let risk = m.pathIndex < rule.paths.count ? rule.paths[m.pathIndex].risk : nil

            // Install scripts get nothing, whatever program they run as.
            if let script = process.marks.script, policy.guardsInstallScripts {
                let quiet = p.id == "packageScripts" && Evaluator.matchesAny(rule.quiet, process, policy: policy)
                var d = Decision(allow: false, report: !quiet, protectionID: "packageScripts", ruleIndex: nil,
                                 reason: "Started by \(script.description)", risk: risk)
                d.userDecisionsApply = false
                return d
            }
            // The package scripts rule only concerns install scripts.
            if p.id == "packageScripts" { continue }

            if let injection = process.marks.injection {
                var d = refuse(p, m, rule, process, policy, risk,
                               reason: "Started with \(injection), which makes \(name) run other code")
                d.userDecisionsApply = false
                return d
            }
            if Evaluator.matchesAny(rule.allow, process, policy: policy, file: path) { continue }
            let who = process.signing?.signerDescription ?? "unknown signature"
            return refuse(p, m, rule, process, policy, risk,
                          reason: "\(name) isn't on the list of programs that may \(verb) these files (\(who))")
        }
        return .pass
    }

    static func refuse(_ p: Protection, _ m: PathIndex.Match, _ rule: FileRule, _ process: ProcessFacts,
                       _ policy: Policy, _ risk: String?, reason: String) -> Decision {
        let quiet = Evaluator.matchesAny(rule.quiet, process, policy: policy)
        return Decision(allow: false, report: !quiet, protectionID: p.id, ruleIndex: m.ruleIndex,
                        reason: reason, risk: risk)
    }

    /// Decide a program start. `target` is the program about to run, with the marks it will have;
    /// `caller` is the process starting it. `context` is only built when a rule applies, since
    /// this runs for every program start on the Mac.
    public static func exec(policy: Policy, target: ProcessFacts, caller: ProcessFacts,
                            context: () -> ExecContext) -> Decision {
        var ctx: ExecContext?
        for p in policy.protections {
            for r in p.execRules {
                if let programs = r.programs, !Evaluator.matchesAny(programs, target, policy: policy) { continue }
                if r.onlyForInstallScripts && target.marks.script == nil { continue }
                if ctx == nil { ctx = context() }
                guard r.condition.matches(ctx!) else { continue }
                // The listed parents get no pass when they are install scripts or were started
                // with a code-injection option.
                let trusted = caller.marks.script == nil && caller.marks.injection == nil
                // A listed parent that ran this through `sh -c "<this program> …"` counts as the
                // parent: macOS's sh and bash hand over in place, so the caller is the shell.
                // Only when the shell's whole command starts with this program, so a shell the
                // parent started for something else (Claude Code's Bash tool) doesn't count.
                let targetName = (target.path as NSString).lastPathComponent
                let viaShell: ProcessFacts? = caller.marks.launcher.flatMap { l in
                    l.commandProgram == targetName ? ProcessFacts(signing: l.signing, path: l.path) : nil
                }
                if trusted, r.unless.contains(where: { e in
                    (Evaluator.matches(e.parent, caller, policy: policy)
                        || viaShell.map { Evaluator.matches(e.parent, $0, policy: policy) } == true)
                        && (e.condition?.matches(ctx!) ?? true)
                }) { continue }
                var reason = r.message
                if let s = target.marks.script { reason += ". Started by \(s.description)." }
                var d = Decision(allow: false, report: true, protectionID: p.id, ruleIndex: nil, reason: reason)
                d.userDecisionsApply = target.marks.script == nil && target.marks.injection == nil
                return d
            }
        }
        return .pass
    }
}

/// One line of the extension's event log (JSON Lines), shared by the extension and the app.
public struct NativeEventRecord: Codable, Sendable {
    public var date: Date
    public var kind: String          // "fileBlocked" | "execBlocked"
    public var protectionID: String?
    public var ruleIndex: Int?
    public var path: String
    public var processPath: String
    public var pid: Int32
    public var pidVersion: Int32?
    public var isWrite: Bool?
    public var ppid: Int32
    public var args: [String]?
    public var lineage: [String]
    public var reason: String
    /// What an attacker gets from the file.
    public var risk: String?
    /// The user was asked about this block, so the app doesn't alert about it again.
    public var prompted: Bool?
    /// The user answered the prompt with Allow, so the access went through.
    public var allowed: Bool?
    /// Refused without an alert or a question.
    public var quiet: Bool?
    /// The program macOS holds responsible for the process, usually the app it came from
    /// (Terminal, Conductor, VS Code).
    public var responsiblePath: String?
    /// For exec blocks: the program that started the blocked one, as the rules saw it. Lets a
    /// refused exemption (`unless: parent`) be checked from the log.
    public var caller: CallerInfo?

    public struct CallerInfo: Codable, Sendable {
        public var path: String
        public var signingID: String?
        public var teamID: String?
        public var isPlatform: Bool
        /// Install script, approvals, code injection, as the rules saw them.
        public var marks: String?

        public init(_ facts: ProcessFacts) {
            path = facts.path
            signingID = facts.signing?.signingID
            teamID = facts.signing?.teamID
            isPlatform = facts.signing?.isPlatform ?? false
            marks = facts.marks.isEmpty ? nil : facts.marks.summary
        }
    }

    public init(date: Date, kind: String, protectionID: String?, ruleIndex: Int?, path: String, processPath: String,
                pid: Int32, pidVersion: Int32? = nil, isWrite: Bool? = nil, ppid: Int32, args: [String]?,
                lineage: [String], reason: String, risk: String? = nil, prompted: Bool? = nil, quiet: Bool? = nil,
                responsiblePath: String? = nil) {
        self.responsiblePath = responsiblePath
        self.date = date
        self.kind = kind
        self.protectionID = protectionID
        self.ruleIndex = ruleIndex
        self.path = path
        self.processPath = processPath
        self.pid = pid
        self.pidVersion = pidVersion
        self.isWrite = isWrite
        self.ppid = ppid
        self.args = args
        self.lineage = lineage
        self.reason = reason
        self.risk = risk
        self.prompted = prompted
        self.quiet = quiet
    }

    /// Nil for kinds this version doesn't know.
    public var securityEvent: SecurityEvent? {
        guard let kind = SecurityEvent.Kind(rawValue: kind) else { return nil }
        var e = SecurityEvent(
            date: date, kind: kind,
            protectionID: protectionID, path: path, processPath: processPath,
            processName: (processPath as NSString).lastPathComponent, pid: pid, ppid: ppid,
            args: args?.joined(separator: " "), detail: reason)
        e.lineage = lineage
        e.pidVersion = pidVersion
        e.isWrite = isWrite
        e.prompted = prompted == true
        e.allowed = allowed == true
        e.quiet = quiet == true
        e.risk = risk
        e.responsiblePath = responsiblePath
        return e
    }
}
