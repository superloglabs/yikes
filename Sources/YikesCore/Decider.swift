import Darwin
import Foundation

/// Decisions for the Endpoint Security extension. Pure functions over the policy, so they can
/// be tested without the kernel.

extension ArgCondition {
    public func matches(_ args: [String]) -> Bool {
        switch self {
        case .anyArgContains(let subs):
            return args.contains { a in subs.contains { a.contains($0) } }
        case .all(let cs):
            return cs.allSatisfy { $0.matches(args) }
        case .any(let cs):
            return cs.contains { $0.matches(args) }
        case .flagContains(let prefix, let chars):
            return args.contains { a in a.hasPrefix(prefix) && chars.contains { a.contains($0) } }
        case .packageManagerCommand(let commands):
            return PackageManagerArgs.runs(commands, in: args)
        }
    }
}

/// Matches file paths against the policy's protected paths (glob(3)-style `*` within a component).
public struct PathIndex: Sendable {
    struct Entry: Sendable {
        let protectionID: String
        let ruleIndex: Int
        let components: [String]
        let isPrefix: Bool
    }

    let entries: [Entry]

    public init(policy: Policy) {
        var e: [Entry] = []
        for p in policy.protections {
            for (i, rule) in p.fileRules.enumerated() {
                for spec in rule.paths {
                    e.append(Entry(protectionID: p.id, ruleIndex: i,
                                   components: PathIndex.split(spec.path), isPrefix: spec.isPrefix))
                }
            }
        }
        entries = e
    }

    static func split(_ p: String) -> [String] { p.split(separator: "/").map(String.init) }

    /// (protection id, rule index) pairs whose paths cover `path`.
    public func matches(_ path: String) -> [(String, Int)] {
        let comps = PathIndex.split(path)
        var out: [(String, Int)] = []
        for e in entries {
            if e.isPrefix ? comps.count < e.components.count : comps.count != e.components.count { continue }
            var ok = true
            for (pat, c) in zip(e.components, comps) where fnmatch(pat, c, 0) != 0 {
                ok = false
                break
            }
            if ok, !out.contains(where: { $0 == (e.protectionID, e.ruleIndex) }) {
                out.append((e.protectionID, e.ruleIndex))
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
    /// Whether the refusal is logged and alerted. Quiet refusals aren't.
    public let report: Bool
    public let protectionID: String?
    public let ruleIndex: Int?
    public let reason: String

    public static let pass = Decision(allow: true, report: false, protectionID: nil, ruleIndex: nil, reason: "")
}

public enum Decider {
    /// Decide a file access. `isWrite` covers opening for writing, create, rename, unlink, truncate, link, clone.
    /// `script` is the package install script that started the process, if any.
    public static func file(policy: Policy, index: PathIndex, path: String, isWrite: Bool,
                            signing: SigningInfo?, processPath: String, script: PackageScript? = nil) -> Decision {
        for (pid, ri) in index.matches(path) {
            guard let p = policy.protections.first(where: { $0.id == pid }), ri < p.fileRules.count else { continue }
            let rule = p.fileRules[ri]
            if rule.access == .writeOnly && !isWrite { continue }
            let v = Evaluator.evaluate(rule, signing: signing, processPath: processPath, script: script)
            if !v.allowed {
                return Decision(allow: false, report: !v.quiet, protectionID: pid, ruleIndex: ri, reason: v.reason)
            }
        }
        return .pass
    }

    /// Decide an exec against the exec rules. `signing` is the binary about to run; `script` is the
    /// package install script the process descends from. `args` is only read when a rule applies,
    /// since this runs for every exec on the Mac.
    public static func exec(policy: Policy, signing: SigningInfo?, script: PackageScript? = nil,
                            args: @autoclosure () -> [String]) -> Decision {
        var argv: [String]?
        for p in policy.protections {
            for r in p.execRules where r.applies(signing: signing, script: script) {
                if argv == nil { argv = args() }
                if r.condition.matches(argv!) {
                    return Decision(allow: false, report: true, protectionID: p.id, ruleIndex: nil, reason: r.message)
                }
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

    public init(date: Date, kind: String, protectionID: String?, ruleIndex: Int?, path: String, processPath: String,
                pid: Int32, pidVersion: Int32? = nil, isWrite: Bool? = nil, ppid: Int32, args: [String]?,
                lineage: [String], reason: String) {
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
        return e
    }
}
