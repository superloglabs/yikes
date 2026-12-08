import Foundation

/// Reads the rules from rules.yaml (embedded as JSON by scripts/generate-rules.rb).
public enum Rules {
    public struct Invalid: Error, CustomStringConvertible {
        public let description: String
    }

    /// The built-in rules. A broken rules file is a programming error, caught by the tests.
    static func load() -> Policy {
        do { return try parse(json: rulesJSON) } catch { fatalError("rules.yaml: \(error)") }
    }

    public static func parse(json: String) throws -> Policy {
        guard let root = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else {
            throw Invalid(description: "not an object")
        }
        var programs: [String: [ProcessMatcher]] = [:]
        for (name, value) in root["programs"] as? [String: Any] ?? [:] {
            programs[name] = try list(value, "programs.\(name)").map { try matcher($0, "programs.\(name)") }
        }
        let general = try parseGeneral(root["general"] as? [String: Any] ?? [:])
        let protections = try (root["protections"] as? [[String: Any]] ?? []).map(parseProtection)
        let policy = Policy(protections: protections, programs: programs, general: general)
        try check(policy)
        return policy
    }

    // MARK: Pieces

    static func parseGeneral(_ g: [String: Any]) throws -> GeneralRules {
        let none = g["no_allowances"] as? [String: Any] ?? [:]
        let scripts = (none["install_scripts"] as? [String: Any])?["env"] as? [String: Any] ?? [:]
        let injection = none["code_injection"] as? [String: Any] ?? [:]
        return GeneralRules(
            installScriptEvents: Set(scripts["npm_lifecycle_event"] as? [String] ?? []),
            injectionEnv: injection["env"] as? [String] ?? [],
            injectionEnvContains: injection["env_contains"] as? [String: [String]] ?? [:],
            injectionArgs: injection["args"] as? [String] ?? [])
    }

    static func parseProtection(_ p: [String: Any]) throws -> Protection {
        guard let id = p["id"] as? String, let title = p["title"] as? String else {
            throw Invalid(description: "protection without id or title")
        }
        let fileRules = try (p["file_rules"] as? [[String: Any]] ?? []).map { try parseFileRule($0, id) }
        let execRules = try (p["exec_rules"] as? [[String: Any]] ?? []).map { try parseExecRule($0, id) }
        var approved: [ApprovedCommand] = []
        for (name, value) in p["approved_commands"] as? [String: Any] ?? [:] {
            guard let c = value as? [String: Any] else { throw Invalid(description: "\(id).\(name)") }
            var command = ApprovedCommand(
                name: name,
                programs: try list(c["programs"] ?? [], "\(id).\(name)").map { try matcher($0, "\(id).\(name)") },
                subcommands: c["subcommands"] as? [String] ?? [],
                refuseArgs: c["refuse_args"] as? [String] ?? [],
                allowedEnvPrefix: c["allowed_env_prefix"] as? String,
                allowedEnv: c["allowed_env"] as? [String] ?? [])
            command.refuseEnv = c["refuse_env"] as? [String] ?? []
            command.envPaths = c["env_paths"] as? [String: [String]] ?? [:]
            approved.append(command)
        }
        return Protection(id: id, title: title, why: p["why"] as? String ?? "",
                          alwaysAllowOffered: p["always_allow_offered"] as? Bool ?? true,
                          fileRules: fileRules, execRules: execRules,
                          approvedCommands: approved.sorted { $0.name < $1.name })
    }

    static func parseFileRule(_ r: [String: Any], _ id: String) throws -> FileRule {
        let paths: [PathSpec] = try (r["paths"] as? [Any] ?? []).map { entry in
            let raw: String
            var risk: String?
            if let s = entry as? String { raw = s }
            else if let d = entry as? [String: Any], let s = d["path"] as? String { raw = s; risk = d["risk"] as? String }
            else { throw Invalid(description: "\(id): bad path entry") }
            // A trailing "/" means everything under the folder.
            return raw.hasSuffix("/") ? PathSpec(String(raw.dropLast()), prefix: true, risk: risk) : PathSpec(raw, risk: risk)
        }
        guard let accessRaw = r["access"] as? String, let access = FileRule.Access(rawValue: accessRaw) else {
            throw Invalid(description: "\(id): access must be read_write or write_only")
        }
        return FileRule(paths: paths, access: access,
                        allow: try refs(r["allow"] ?? [], id), quiet: try refs(r["quiet"] ?? [], id))
    }

    static func parseExecRule(_ r: [String: Any], _ id: String) throws -> ExecRule {
        let programs: [ProgramRef]? = (r["programs"] as? String) == "any" ? nil : try refs(r["programs"] ?? [], id)
        guard let when = r["when"], let message = r["message"] as? String else {
            throw Invalid(description: "\(id): exec rule needs when and message")
        }
        return ExecRule(programs: programs, onlyForInstallScripts: (r["only_for"] as? String) == "install_scripts",
                        condition: try condition(when, id), unless: try exceptions(r["unless"] ?? [], id),
                        message: message)
    }

    static func condition(_ value: Any, _ id: String) throws -> ArgCondition {
        guard let d = value as? [String: Any], d.count == 1, let first = d.first else {
            throw Invalid(description: "\(id): a condition has exactly one key")
        }
        let v = first.value
        switch first.key {
        case "any": return .any(try (v as? [Any] ?? []).map { try condition($0, id) })
        case "all": return .all(try (v as? [Any] ?? []).map { try condition($0, id) })
        case "arg_contains": return .anyArgContains(v as? [String] ?? [])
        case "arg_equals": return .anyArgEquals(v as? [String] ?? [])
        case "arg_starts_with": return .anyArgStartsWith(v as? [String] ?? [])
        case "args_start": return .argsStart(v as? [String] ?? [])
        case "package_manager_command": return .packageManagerCommand(v as? [String] ?? [])
        case "target_file_has_xattr":
            guard let name = v as? String else { throw Invalid(description: "\(id): target_file_has_xattr") }
            return .targetFileHasXattr(name)
        case "flag_contains":
            guard let f = v as? [String: Any], let prefix = f["prefix"] as? String, let chars = f["chars"] as? [String] else {
                throw Invalid(description: "\(id): flag_contains needs prefix and chars")
            }
            return .flagContains(prefix: prefix, chars: chars)
        default:
            throw Invalid(description: "\(id): unknown condition \(first.key)")
        }
    }

    static func exceptions(_ value: Any, _ id: String) throws -> [ExecException] {
        try list(value, id).map { item in
            guard let d = item as? [String: Any], let parent = d["parent"] else {
                throw Invalid(description: "\(id): an exception needs a parent")
            }
            guard let ref = try refs(parent, id).first else { throw Invalid(description: "\(id): empty parent") }
            return ExecException(parent: ref, condition: try d["when"].map { try condition($0, id) })
        }
    }

    static func refs(_ value: Any, _ id: String) throws -> [ProgramRef] {
        try list(value, id).map { item in
            if let name = item as? String { return .group(name) }
            return .matcher(try matcher(item, id))
        }
    }

    static func matcher(_ value: Any, _ id: String) throws -> ProcessMatcher {
        var m = try programMatcher(value, id)
        if let d = value as? [String: Any], let only = d["only_paths"] {
            guard let list = only as? [String], !list.isEmpty else { throw Invalid(description: "\(id): only_paths needs a list of paths") }
            m.onlyPaths = list
        }
        return m
    }

    static func programMatcher(_ value: Any, _ id: String) throws -> ProcessMatcher {
        guard let d = value as? [String: Any] else { throw Invalid(description: "\(id): bad program \(value)") }
        let name = d["name"] as? String
        if let apple = d["apple"] as? String {
            return ProcessMatcher(label: name ?? apple.replacingOccurrences(of: "com.apple.", with: ""),
                                  signingID: apple, platformBinary: true)
        }
        if let team = d["team"] as? String {
            return ProcessMatcher(label: name ?? "Team \(team)", teamID: team, signingID: d["signing_id"] as? String)
        }
        if d["notarized_app"] as? Bool == true {
            return ProcessMatcher(label: name ?? "Notarized apps", notarizedApp: true)
        }
        if let path = d["path"] as? String {
            return ProcessMatcher(label: name ?? (path as NSString).lastPathComponent, binaryPath: path)
        }
        throw Invalid(description: "\(id): a program needs apple, team or path")
    }

    static func list(_ value: Any, _ id: String) throws -> [Any] {
        if let a = value as? [Any] { return a }
        if value is [String: Any] || value is String { return [value] }
        throw Invalid(description: "\(id): expected a list")
    }

    /// Every group a rule names must exist.
    static func check(_ p: Policy) throws {
        let known = Set(p.programs.keys).union(p.approvedCommands.map(\.name)).union(["package_manager_itself", "package_managers_you_run"])
        var ids = Set<String>()
        for prot in p.protections {
            guard ids.insert(prot.id).inserted else { throw Invalid(description: "duplicate protection \(prot.id)") }
            let refs = prot.fileRules.flatMap { $0.allow + $0.quiet }
                + prot.execRules.flatMap { ($0.programs ?? []) + $0.unless.map(\.parent) }
            for case .group(let g) in refs where !known.contains(g) {
                throw Invalid(description: "\(prot.id): unknown program group \(g)")
            }
        }
    }
}
