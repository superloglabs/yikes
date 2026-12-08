import Foundation

// The rules Yikes enforces, as listed in rules.yaml (see Rules.swift for loading). Every rule
// blocks. User decisions (allowed apps and processes) are kept apart, in ExtensionState.

/// Identifies a program by code signature. All non-nil fields must match.
public struct ProcessMatcher: Codable, Hashable, Sendable {
    public var teamID: String?
    public var signingID: String?
    public var platformBinary: Bool?
    /// Binary path. May contain `*` (any characters) and start with `~/` (any home folder). Only
    /// for folders a script can't write to.
    public var binaryPath: String?
    /// Any third-party app: developer-signed, notarized by Apple, inside an app bundle, and not an
    /// interpreter.
    public var notarizedApp: Bool?
    /// Only for these files (patterns as in `binaryPath`). Nil: every file the rule covers.
    public var onlyPaths: [String]?
    /// Human-readable name for the UI.
    public var label: String

    public init(label: String, teamID: String? = nil, signingID: String? = nil,
                platformBinary: Bool? = nil, binaryPath: String? = nil, notarizedApp: Bool? = nil) {
        self.label = label
        self.notarizedApp = notarizedApp
        self.teamID = teamID
        self.signingID = signingID
        self.platformBinary = platformBinary
        self.binaryPath = binaryPath
    }

    public static func platform(_ signingID: String, _ label: String) -> ProcessMatcher {
        ProcessMatcher(label: label, signingID: signingID, platformBinary: true)
    }
}

/// A program on a rule's list: a matcher, or the name of a group (`programs` in rules.yaml), an
/// approved command, or `package_manager_itself`.
public enum ProgramRef: Hashable, Sendable {
    case matcher(ProcessMatcher)
    case group(String)
}

public struct PathSpec: Hashable, Sendable {
    /// Absolute path, or `~/…` for every user's home folder. May contain `*` within a component.
    public var path: String
    /// Match everything under `path`.
    public var isPrefix: Bool
    /// What an attacker gets from the file. Shown to the user.
    public var risk: String?

    public init(_ path: String, prefix: Bool = false, risk: String? = nil) {
        self.path = path
        self.isPrefix = prefix
        self.risk = risk
    }

    /// The real paths this stands for: `~/` in each home folder, plus where a symlinked dotfile
    /// actually lives, because Endpoint Security reports resolved paths.
    public func expanded(homes: [String]) -> [String] {
        let paths = path.hasPrefix("~/") ? homes.map { $0 + path.dropFirst(1) } : [path]
        var out: [String] = []
        for p in paths {
            out.append(p)
            // Don't look inside ~/Library: macOS asks the user when a program reads other apps' folders.
            guard !p.contains("*"), !p.contains("/Library/") else { continue }
            let real = (p as NSString).resolvingSymlinksInPath
            if real != p, !out.contains(real) { out.append(real) }
        }
        return out
    }
}

/// Only the listed programs may touch the paths; everything else is refused.
public struct FileRule: Hashable, Sendable {
    public enum Access: String, Hashable, Sendable {
        case readWrite = "read_write"
        case writeOnly = "write_only"
    }

    public var paths: [PathSpec]
    public var access: Access
    public var allow: [ProgramRef]
    /// Refused without an alert or a question.
    public var quiet: [ProgramRef]

    public init(paths: [PathSpec], access: Access, allow: [ProgramRef] = [], quiet: [ProgramRef] = []) {
        self.paths = paths
        self.access = access
        self.allow = allow
        self.quiet = quiet
    }
}

/// Condition on the argv of a program about to start.
public indirect enum ArgCondition: Hashable, Sendable {
    /// Some argument contains one of these substrings.
    case anyArgContains([String])
    /// Some argument equals one of these.
    case anyArgEquals([String])
    /// Some argument starts with one of these.
    case anyArgStartsWith([String])
    /// The arguments after the program start with these.
    case argsStart([String])
    /// Every condition holds.
    case all([ArgCondition])
    /// Some condition holds.
    case any([ArgCondition])
    /// Some argument starts with `prefix` and contains one of `chars`.
    case flagContains(prefix: String, chars: [String])
    /// Runs a package manager (npm, pnpm, yarn, bun) with one of these commands.
    case packageManagerCommand([String])
    /// A file named in the arguments has this extended attribute.
    case targetFileHasXattr(String)
}

public struct ExecRule: Hashable, Sendable {
    /// Programs the rule applies to (the program about to start). Nil: any program.
    public var programs: [ProgramRef]?
    /// Only in processes started by a package install script.
    public var onlyForInstallScripts: Bool
    public var condition: ArgCondition
    /// Not refused when the process starting the program is one of these.
    public var unless: [ExecException]
    public var message: String

    public init(programs: [ProgramRef]?, onlyForInstallScripts: Bool = false, condition: ArgCondition,
                unless: [ExecException] = [], message: String) {
        self.programs = programs
        self.onlyForInstallScripts = onlyForInstallScripts
        self.condition = condition
        self.unless = unless
        self.message = message
    }
}

/// An exec rule doesn't apply when this program starts it, optionally only with certain arguments.
public struct ExecException: Hashable, Sendable {
    public var parent: ProgramRef
    public var condition: ArgCondition?

    public init(parent: ProgramRef, condition: ArgCondition? = nil) {
        self.parent = parent
        self.condition = condition
    }
}

/// A command whose processes may write where the rules otherwise refuse, e.g. `brew upgrade`.
public struct ApprovedCommand: Hashable, Sendable {
    public var name: String
    /// The program (a script, for brew and pyenv), matched by path.
    public var programs: [ProcessMatcher]
    public var subcommands: [String]
    /// Kinds of argument that cancel the approval: `tap_formula`, `file_path`, `url`.
    public var refuseArgs: [String]
    /// Environment variables with this prefix must be in `allowedEnv`, or there's no approval.
    public var allowedEnvPrefix: String?
    public var allowedEnv: [String]
    /// Any of these set means no approval. A name ending in `_` is a prefix.
    public var refuseEnv: [String] = []
    /// Colon-separated path lists (PYENV_HOOK_PATH): every entry must match one of the patterns.
    public var envPaths: [String: [String]] = [:]
}

/// One group of rules shown in the UI (browsers, SSH keys, ...).
public struct Protection: Identifiable, Hashable, Sendable {
    public var id: String
    public var title: String
    /// Why it exists. Shown to the user.
    public var why: String
    /// Whether "Always allow" may be offered for this protection.
    public var alwaysAllowOffered: Bool
    public var fileRules: [FileRule]
    public var execRules: [ExecRule]
    public var approvedCommands: [ApprovedCommand]

    public init(id: String, title: String, why: String = "", alwaysAllowOffered: Bool = true,
                fileRules: [FileRule] = [], execRules: [ExecRule] = [], approvedCommands: [ApprovedCommand] = []) {
        self.id = id
        self.title = title
        self.why = why
        self.alwaysAllowOffered = alwaysAllowOffered
        self.fileRules = fileRules
        self.execRules = execRules
        self.approvedCommands = approvedCommands
    }
}

/// Rules that apply to every protection.
public struct GeneralRules: Hashable, Sendable {
    /// `npm_lifecycle_event` values that mark an install script.
    public var installScriptEvents: Set<String>
    /// Environment variables that make a program run other code.
    public var injectionEnv: [String]
    /// Environment variables that make a program run other code when they contain one of these.
    public var injectionEnvContains: [String: [String]]
    /// Argument patterns (`*` = anything) that make a program run other code.
    public var injectionArgs: [String]

    public init(installScriptEvents: Set<String> = [], injectionEnv: [String] = [],
                injectionEnvContains: [String: [String]] = [:], injectionArgs: [String] = []) {
        self.installScriptEvents = installScriptEvents
        self.injectionEnv = injectionEnv
        self.injectionEnvContains = injectionEnvContains
        self.injectionArgs = injectionArgs
    }
}

public struct Policy: Hashable, Sendable {
    public var protections: [Protection]
    /// Named program groups (`programs` in rules.yaml).
    public var programs: [String: [ProcessMatcher]]
    public var general: GeneralRules

    public init(protections: [Protection], programs: [String: [ProcessMatcher]] = [:],
                general: GeneralRules = GeneralRules()) {
        self.protections = protections
        self.programs = programs
        self.general = general
    }

    /// The built-in rules from rules.yaml.
    public static let builtIn: Policy = Rules.load()

    /// The built-in protections the user hasn't switched off.
    public static func active(disabled: [String]) -> Policy {
        var p = builtIn
        p.protections.removeAll { disabled.contains($0.id) }
        return p
    }

    public func protection(_ id: String) -> Protection? {
        protections.first { $0.id == id }
    }

    /// Whether install scripts get no allowances (the package scripts protection is on).
    public var guardsInstallScripts: Bool { protection("packageScripts") != nil }

    public var approvedCommands: [ApprovedCommand] { protections.flatMap(\.approvedCommands) }

    /// The matchers a reference stands for (empty for approved commands and special names).
    public func matchers(_ ref: ProgramRef) -> [ProcessMatcher] {
        switch ref {
        case .matcher(let m): return [m]
        case .group(let name): return programs[name] ?? []
        }
    }

    /// Names to show for a list of programs.
    public func labels(_ refs: [ProgramRef]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for r in refs {
            let names: [String]
            switch r {
            case .matcher(let m): names = [m.label]
            case .group(let g):
                if let list = programs[g] { names = list.map(\.label) }
                else if let c = approvedCommands.first(where: { $0.name == g }) {
                    names = ["\(c.programs.first?.label ?? c.name) (\(c.subcommands.joined(separator: ", ")))"]
                } else { names = [g] }
            }
            for n in names where seen.insert(n).inserted { out.append(n) }
        }
        return out
    }
}
