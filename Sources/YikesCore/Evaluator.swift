import Foundation

/// Judges one file access against a rule, independent of the engine that observed it.
public enum Evaluator {
    public struct Verdict: Hashable, Sendable {
        public let allowed: Bool
        public let reason: String
        /// Refuse without an alert.
        public var quiet = false
    }

    public static func matches(_ m: ProcessMatcher, signing s: SigningInfo?, path: String) -> Bool {
        if let bp = m.binaryPath, bp != path { return false }
        if m.teamID != nil || m.signingID != nil || m.platformBinary == true {
            guard let s else { return false }
            if let t = m.teamID, t != s.teamID { return false }
            if let sid = m.signingID, sid != s.signingID { return false }
            if m.platformBinary == true, !s.isPlatform { return false }
        }
        return true
    }

    /// `script` is the package install script that started the process, if any.
    public static func evaluate(_ rule: FileRule, signing: SigningInfo?, processPath: String,
                                script: PackageScript? = nil) -> Verdict {
        let who = signing?.signerDescription ?? "unknown signature"
        let hit = rule.processes.first { matches($0, signing: signing, path: processPath) }
        switch rule.kind {
        case .onlyAllowed:
            if let hit { return Verdict(allowed: true, reason: "\(hit.label) is allowed (\(who))") }
            return Verdict(allowed: false, reason: "Not on the allowlist (\(who))")
        case .denied:
            if let hit { return Verdict(allowed: false, reason: "\(hit.label) is a tool stealer scripts use to copy secrets") }
            return Verdict(allowed: true, reason: "Not one of the blocked shell tools (\(who))")
        case .deniedToPackageScripts:
            if let script {
                return Verdict(allowed: false, reason: "Started by \(script.description)",
                               quiet: rule.quietForPackageManagers && script.isPackageManager)
            }
            return Verdict(allowed: true, reason: "Not started by a package install script")
        }
    }
}
