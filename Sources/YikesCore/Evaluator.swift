import Darwin
import Foundation

/// A process as the rules see it.
public struct ProcessFacts: Sendable {
    public var signing: SigningInfo?
    public var path: String
    public var marks: ProcessMarks
    /// Whether Apple notarized the program. Asked only when a rule needs it: it reads the
    /// signature from disk.
    public var isNotarized: @Sendable () -> Bool

    public init(signing: SigningInfo?, path: String, marks: ProcessMarks = ProcessMarks(),
                isNotarized: @escaping @Sendable () -> Bool = { false }) {
        self.signing = signing
        self.path = path
        self.marks = marks
        self.isNotarized = isNotarized
    }
}

/// Matches programs against rule lists.
public enum Evaluator {
    /// Programs that run whatever script they're given; never "a real app".
    static let interpreters = ["node", "python", "ruby", "java", "perl", "php", "bun", "deno", "osascript"]

    /// Chrome runs from a copy of itself named "Google Chrome.app.bundle" (in the temp folder), so
    /// an update can replace the app while it runs.
    static func isInAppBundle(_ path: String) -> Bool {
        path.contains(".app/Contents/") || path.contains(".app.bundle/Contents/")
    }

    /// A real third-party app: developer-signed (not Apple), inside an app bundle, not an
    /// interpreter, and notarized.
    public static func isNotarizedApp(_ facts: ProcessFacts) -> Bool {
        guard let s = facts.signing, s.teamID != nil, !s.isPlatform, isInAppBundle(facts.path) else { return false }
        let name = (facts.path as NSString).lastPathComponent.lowercased()
        if interpreters.contains(where: { name == $0 || name.hasPrefix($0 + "3") || name.hasPrefix($0 + "2") }) { return false }
        return facts.isNotarized()
    }

    public static func matches(_ m: ProcessMatcher, signing s: SigningInfo?, path: String) -> Bool {
        if m.notarizedApp == true { return false }   // needs the full facts; see matches(_:_:policy:)
        if let bp = m.binaryPath, !pathMatches(bp, path) { return false }
        if m.teamID != nil || m.signingID != nil || m.platformBinary == true {
            guard let s else { return false }
            if let t = m.teamID, t != s.teamID { return false }
            if let sid = m.signingID, sid != s.signingID { return false }
            if m.platformBinary == true, !s.isPlatform { return false }
        }
        return true
    }

    /// `pattern` may contain `*` (any characters, `/` included) and start with `~/` (any home folder).
    public static func pathMatches(_ pattern: String?, _ path: String) -> Bool {
        guard let pattern else { return false }
        let p = pattern.hasPrefix("~/") ? "/Users/*/" + pattern.dropFirst(2) : pattern
        return fnmatch(p, path, 0) == 0
    }

    /// Whether `ref` covers this process. `file` is the file being accessed, for matchers limited
    /// to some files (`only_paths`); without it those never match.
    public static func matches(_ ref: ProgramRef, _ facts: ProcessFacts, policy: Policy, file: String? = nil) -> Bool {
        func covers(_ m: ProcessMatcher) -> Bool {
            if let only = m.onlyPaths {
                guard let file, only.contains(where: { pathMatches($0, file) }) else { return false }
            }
            return m.notarizedApp == true ? isNotarizedApp(facts) : matches(m, signing: facts.signing, path: facts.path)
        }
        switch ref {
        case .matcher(let m):
            return covers(m)
        case .group(let name):
            if let list = policy.programs[name] {
                return list.contains(where: covers)
            }
            if name == "package_manager_itself" { return facts.marks.script?.isPackageManager == true }
            if name == "package_managers_you_run" { return facts.marks.packageManager && facts.marks.script == nil }
            return facts.marks.approvals.contains(name)
        }
    }

    public static func matchesAny(_ refs: [ProgramRef], _ facts: ProcessFacts, policy: Policy, file: String? = nil) -> Bool {
        refs.contains { matches($0, facts, policy: policy, file: file) }
    }
}
