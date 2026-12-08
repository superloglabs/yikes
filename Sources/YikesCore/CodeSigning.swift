import Foundation
import Security

public struct SigningInfo: Hashable, Sendable {
    public let signingID: String?
    public let teamID: String?
    public let isPlatform: Bool
    /// Leaf certificate common name, e.g. "Developer ID Application: Google LLC (EQHXZ8M8AV)".
    public var authority: String? = nil

    public init(signingID: String?, teamID: String?, isPlatform: Bool, authority: String? = nil) {
        self.signingID = signingID
        self.teamID = teamID
        self.isPlatform = isPlatform
        self.authority = authority
    }

    /// Short human description of who signed the binary.
    public var signerDescription: String {
        if isPlatform { return "Apple system binary" }
        if let team = teamID {
            if let a = authority, let colon = a.firstIndex(of: ":") {
                return a[a.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
            return "Team \(team)"
        }
        return "unsigned (ad-hoc)"
    }
    /// Signed with a stable identity (team or Apple platform), as opposed to ad-hoc.
    public var isStable: Bool { teamID != nil || isPlatform }
}

public enum CodeSigning {
    /// Reads the signature of an executable or app bundle without running it.
    public static func info(at path: String) -> SigningInfo? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess,
              let code else { return nil }
        var dict: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &dict) == errSecSuccess,
              let info = dict as? [String: Any] else { return nil }
        let platform = (info[kSecCodeInfoPlatformIdentifier as String] as? NSNumber)?.intValue ?? 0
        var authority: String?
        if let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate], let leaf = certs.first {
            authority = SecCertificateCopySubjectSummary(leaf) as String?
        }
        return SigningInfo(
            signingID: info[kSecCodeInfoIdentifier as String] as? String,
            teamID: info[kSecCodeInfoTeamIdentifier as String] as? String,
            // Apple's own binaries: platform identifier set, or signed "Software Signing" with no team.
            isPlatform: platform != 0 || (info[kSecCodeInfoTeamIdentifier as String] == nil && authority == "Software Signing"),
            authority: authority
        )
    }

    /// Whether Apple notarized the program at `path`. Reads its signature from disk, so the
    /// extension caches the answer per path and file change time.
    public static func isNotarized(path: String) -> Bool {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return false }
        var req: SecRequirement?
        guard SecRequirementCreateWithString("notarized" as CFString, [], &req) == errSecSuccess, let req else { return false }
        return SecStaticCodeCheckValidity(code, [], req) == errSecSuccess
    }

    /// A program installed by Homebrew: `/opt/homebrew/Cellar/<formula>/<version>/…`. Only approved
    /// brew commands can write there (toolchain protection), so its path identifies it.
    public static func isHomebrewProgram(_ path: String) -> Bool {
        homebrewPattern(path) != nil
    }

    /// The path with the version folder as a wildcard, so the match survives upgrades.
    static func homebrewPattern(_ path: String) -> String? {
        for cellar in ["/opt/homebrew/Cellar/", "/usr/local/Cellar/"] where path.hasPrefix(cellar) {
            let parts = path.dropFirst(cellar.count).split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count >= 3 else { return nil }
            return cellar + parts[0] + "/*/" + parts[2...].joined(separator: "/")
        }
        return nil
    }

    /// Matcher for always denying the program at `path`. Apple's tools by signing ID (so `zsh` is
    /// denied wherever it runs from), apps by team, everything else by path. Denying more than
    /// intended only makes Yikes stricter.
    public static func denyMatcher(forProcessAt path: String, label: String) -> ProcessMatcher {
        let info = info(at: path)
        if let info, info.isPlatform, let sid = info.signingID { return .platform(sid, label) }
        if let info, let team = info.teamID { return ProcessMatcher(label: label, teamID: team, signingID: info.signingID) }
        return ProcessMatcher(label: label, binaryPath: homebrewPattern(path) ?? path)
    }

    /// Best matcher for allowing the process at `path`.
    public static func matcher(forProcessAt path: String, label: String) -> ProcessMatcher {
        let info = info(at: path)
        if let info, let team = info.teamID, !info.isPlatform {
            return ProcessMatcher(label: label, teamID: team, signingID: info.signingID)
        }
        if let pattern = homebrewPattern(path) {
            return ProcessMatcher(label: label, binaryPath: pattern)
        }
        return ProcessMatcher(label: label, binaryPath: path)
    }
}
