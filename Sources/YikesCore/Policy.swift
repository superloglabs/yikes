import Foundation

/// The rules Yikes enforces. Built in (see Catalog); the user only turns protection on or off
/// and adds exceptions from block alerts. Every rule blocks.

/// Identifies a process by code signature. All non-nil fields must match.
public struct ProcessMatcher: Codable, Hashable, Sendable {
    public var teamID: String?
    public var signingID: String?
    public var platformBinary: Bool?
    /// Last resort for ad-hoc signed tools (e.g. Homebrew). Breaks when the binary moves on upgrade.
    public var binaryPath: String?
    /// Human-readable name for the UI.
    public var label: String

    public init(label: String, teamID: String? = nil, signingID: String? = nil,
                platformBinary: Bool? = nil, binaryPath: String? = nil) {
        self.label = label
        self.teamID = teamID
        self.signingID = signingID
        self.platformBinary = platformBinary
        self.binaryPath = binaryPath
    }

    public static func platform(_ signingID: String, _ label: String) -> ProcessMatcher {
        ProcessMatcher(label: label, signingID: signingID, platformBinary: true)
    }
}

public struct PathSpec: Codable, Hashable, Sendable {
    /// Absolute path. May contain glob(3) wildcards.
    public var path: String
    /// Match everything under `path`.
    public var isPrefix: Bool

    public init(_ path: String, prefix: Bool = false) {
        self.path = path
        self.isPrefix = prefix
    }
}

public struct FileRule: Codable, Hashable, Sendable {
    public enum Kind: String, Codable, Sendable {
        /// Only the listed processes may access the paths.
        case onlyAllowed
        /// The listed processes may not access the paths.
        case denied
        /// Processes started by a package install script (npm, pnpm, yarn, bun) may not access the paths.
        case deniedToPackageScripts
    }

    public enum Access: String, Codable, Sendable {
        case readWrite
        case writeOnly
    }

    public var paths: [PathSpec]
    public var processes: [ProcessMatcher]
    public var kind: Kind
    public var access: Access
    /// Block without an alert when the process is the package manager itself (npm, pnpm, …) reading
    /// its own config from an install script. Some packages' install scripts run `npm install` as a
    /// fallback; npm carries on without the file.
    public var quietForPackageManagers: Bool

    public init(paths: [PathSpec], processes: [ProcessMatcher], kind: Kind, access: Access,
                quietForPackageManagers: Bool = false) {
        self.paths = paths
        self.processes = processes
        self.kind = kind
        self.access = access
        self.quietForPackageManagers = quietForPackageManagers
    }
}

/// Condition on the argv of a process about to exec.
public enum ArgCondition: Codable, Hashable, Sendable {
    /// Some argument contains one of these substrings.
    case anyArgContains([String])
    /// Every condition holds.
    case all([ArgCondition])
    /// Some condition holds.
    case any([ArgCondition])
    /// Some argument starts with `prefix` and contains one of `chars`.
    case flagContains(prefix: String, chars: [String])
    /// Runs a package manager (npm, pnpm, yarn, bun) with one of these commands.
    case packageManagerCommand([String])
}

public struct ExecRule: Codable, Hashable, Sendable {
    /// Signing IDs of the binaries this rule applies to (Apple platform binaries).
    public var platformSigningIDs: [String]
    /// Applies to any binary, but only in processes started by a package install script.
    public var packageScriptsOnly: Bool
    public var condition: ArgCondition
    public var message: String

    public init(platformSigningIDs: [String], condition: ArgCondition, message: String) {
        self.platformSigningIDs = platformSigningIDs
        self.packageScriptsOnly = false
        self.condition = condition
        self.message = message
    }

    public init(packageScripts condition: ArgCondition, message: String) {
        self.platformSigningIDs = []
        self.packageScriptsOnly = true
        self.condition = condition
        self.message = message
    }

    /// Whether the rule covers this exec.
    public func applies(signing: SigningInfo?, script: PackageScript?) -> Bool {
        if packageScriptsOnly { return script != nil }
        guard let s = signing, s.isPlatform, let sid = s.signingID else { return false }
        return platformSigningIDs.contains(sid)
    }
}

/// One group of rules shown in the UI (browsers, SSH keys, ...).
public struct Protection: Codable, Identifiable, Hashable, Sendable {
    public var id: String
    public var title: String
    public var summary: String
    public var fileRules: [FileRule]
    public var execRules: [ExecRule]
    /// Whether an app can be added as an exception. Only allowlist rules have a list to add to.
    public var allowsAddingProcesses: Bool {
        fileRules.contains { $0.kind == .onlyAllowed }
    }

    public init(id: String, title: String, summary: String,
                fileRules: [FileRule] = [], execRules: [ExecRule] = []) {
        self.id = id
        self.title = title
        self.summary = summary
        self.fileRules = fileRules
        self.execRules = execRules
    }
}

public struct Policy: Codable, Hashable, Sendable {
    public var protections: [Protection]

    public init(protections: [Protection]) {
        self.protections = protections
    }

    /// Combines per-user policies into one, keeping one protection per id.
    public static func merged(_ policies: [Policy]) -> Policy {
        var out: [Protection] = []
        for p in policies {
            for prot in p.protections {
                if let i = out.firstIndex(where: { $0.id == prot.id }) {
                    for rule in prot.fileRules where !out[i].fileRules.contains(rule) {
                        out[i].fileRules.append(rule)
                    }
                    for rule in prot.execRules where !out[i].execRules.contains(rule) {
                        out[i].execRules.append(rule)
                    }
                } else {
                    out.append(prot)
                }
            }
        }
        return Policy(protections: out)
    }
}
