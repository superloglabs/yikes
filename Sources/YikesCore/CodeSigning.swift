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

    /// Team ID of an installed app, if present.
    public static func teamID(ofApp path: String) -> String? {
        guard FileManager.default.fileExists(atPath: path) else { return nil }
        return info(at: path)?.teamID
    }

    /// Best matcher for allowing the process at `path`.
    public static func matcher(forProcessAt path: String, label: String) -> ProcessMatcher {
        guard let info = info(at: path) else { return ProcessMatcher(label: label, binaryPath: path) }
        if let team = info.teamID {
            return ProcessMatcher(label: label, teamID: team, signingID: info.signingID)
        }
        if info.isPlatform, let sid = info.signingID {
            return .platform(sid, label)
        }
        return ProcessMatcher(label: label, binaryPath: path)
    }
}
