import Foundation

/// Built-in protections, resolved against what is installed on this Mac.
public struct Catalog {
    public let home: String
    public let fileExists: (String) -> Bool
    public let teamIDOfApp: (String) -> String?

    public init(home: String = NSHomeDirectory(),
                fileExists: @escaping (String) -> Bool = { FileManager.default.fileExists(atPath: $0) },
                teamIDOfApp: @escaping (String) -> String? = CodeSigning.teamID(ofApp:)) {
        self.home = home
        self.fileExists = fileExists
        let cache = TeamCache()
        self.teamIDOfApp = { path in cache.get(path) { teamIDOfApp(path) } }
    }

    func h(_ p: String) -> String { (home as NSString).appendingPathComponent(p) }

    // MARK: - Process sets

    /// Built-in tools that infostealer scripts use to read, pack and send secrets.
    public static let livingOffTheLand: [ProcessMatcher] = [
        ("com.apple.cp", "cp"), ("com.apple.mv", "mv"), ("com.apple.cat", "cat"), ("com.apple.ditto", "ditto"),
        ("com.apple.zip", "zip"), ("com.apple.bsdtar", "tar"), ("com.apple.sqlite3", "sqlite3"),
        ("com.apple.curl", "curl"), ("com.apple.b64encode", "base64"), ("com.apple.openssl", "openssl"),
        ("com.apple.scp", "scp"), ("com.apple.rsync", "rsync"), ("com.apple.perl", "perl"),
        ("com.apple.xxd", "xxd"), ("com.apple.hdiutil", "hdiutil"), ("com.apple.dd", "dd"),
        ("com.apple.nc", "nc"), ("com.apple.osascript", "osascript"), ("com.apple.zsh", "zsh"),
        ("com.apple.bash", "bash"), ("com.apple.sh", "sh"), ("com.apple.dash", "dash"),
        ("com.apple.head", "head"), ("com.apple.strings", "strings"),
        ("com.apple.find", "find"),
    ].map { ProcessMatcher.platform($0.0, $0.1) }

    static let backup = ProcessMatcher.platform("com.apple.backupd", "Time Machine")

    struct App {
        let name: String
        let bundlePath: String
    }

    static let editors: [App] = [
        App(name: "Visual Studio Code", bundlePath: "/Applications/Visual Studio Code.app"),
        App(name: "Cursor", bundlePath: "/Applications/Cursor.app"),
        App(name: "Zed", bundlePath: "/Applications/Zed.app"),
        App(name: "Sublime Text", bundlePath: "/Applications/Sublime Text.app"),
        App(name: "BBEdit", bundlePath: "/Applications/BBEdit.app"),
        App(name: "Nova", bundlePath: "/Applications/Nova.app"),
        App(name: "Windsurf", bundlePath: "/Applications/Windsurf.app"),
    ]

    func editorMatchers() -> [ProcessMatcher] {
        var m = Catalog.editors.compactMap { app in teamIDOfApp(app.bundlePath).map { ProcessMatcher(label: app.name, teamID: $0) } }
        m += [
            .platform("com.apple.vim", "vim"),
            .platform("com.apple.pico", "nano"),
            .platform("com.apple.TextEdit", "TextEdit"),
            // Command Line Tools git, for `git config --global`.
            ProcessMatcher(label: "git", teamID: "59GAB85EFG", signingID: "com.apple.git"),
        ]
        return m
    }

    // MARK: - Protections

    struct Browser {
        let name: String
        let app: String
        let dataDir: String
        let files: [String]
    }

    func browsers() -> [Browser] {
        let chromium = ["Cookies", "Login Data", "Web Data", "Network/Cookies"]
        let lib = "Library/Application Support/"
        return [
            Browser(name: "Chrome", app: "/Applications/Google Chrome.app", dataDir: h(lib + "Google/Chrome"), files: chromium),
            Browser(name: "Brave", app: "/Applications/Brave Browser.app", dataDir: h(lib + "BraveSoftware/Brave-Browser"), files: chromium),
            Browser(name: "Edge", app: "/Applications/Microsoft Edge.app", dataDir: h(lib + "Microsoft Edge"), files: chromium),
            Browser(name: "Arc", app: "/Applications/Arc.app", dataDir: h(lib + "Arc/User Data"), files: chromium),
            Browser(name: "Vivaldi", app: "/Applications/Vivaldi.app", dataDir: h(lib + "Vivaldi"), files: chromium),
            Browser(name: "Firefox", app: "/Applications/Firefox.app", dataDir: h(lib + "Firefox/Profiles"),
                    files: ["cookies.sqlite", "logins.json", "key4.db"]),
                // Only check the app bundle. macOS treats browser profile folders as another app's
        // private data and blocks (and notifies about) any look inside them.
        ].filter { fileExists($0.app) }
    }

    func browserProtection(_ e: Enforcement) -> Protection {
        let rules: [FileRule] = browsers().compactMap { b in
            guard let team = teamIDOfApp(b.app) else { return nil }
            var paths = b.files.map { PathSpec(b.dataDir + "/*/" + $0) }
            // Crypto wallet extensions (MetaMask, Phantom, ...) store vaults here.
            if !b.files.contains("cookies.sqlite") {
                paths.append(PathSpec(b.dataDir + "/*/Local Extension Settings", prefix: true))
            }
            return FileRule(paths: paths,
                            processes: [ProcessMatcher(label: b.name, teamID: team), Catalog.backup],
                            kind: .onlyAllowed, access: .readWrite)
        }
        let names = browsers().map(\.name).joined(separator: ", ")
        return Protection(
            id: "browsers", title: "Browser sessions & passwords",
            summary: names.isEmpty ? "No supported browser found" : "Only the browser itself can read cookies, saved logins and wallet extensions (\(names))",
            enforcement: e, fileRules: rules)
    }

    func keychainProtection(_ e: Enforcement) -> Protection {
        Protection(
            id: "keychain", title: "Keychain files",
            summary: "Shell tools can't copy login.keychain-db",
            enforcement: e,
            fileRules: [FileRule(paths: [PathSpec(h("Library/Keychains"), prefix: true)],
                                 processes: Catalog.livingOffTheLand, kind: .denied, access: .readWrite)])
    }

    func devSecretsProtection(_ e: Enforcement) -> Protection {
        let keys = ["id_rsa", "id_ecdsa", "id_ed25519", "id_dsa", "id_ecdsa_sk", "id_ed25519_sk"].map { PathSpec(h(".ssh/" + $0)) }
        let files = [".aws/credentials", ".kube/config", ".docker/config.json", ".netrc", ".git-credentials",
                     ".config/gh/hosts.yml", ".npmrc", ".pypirc", ".config/hub"].map { PathSpec(h($0)) }
        let dirs = [".aws/sso/cache", ".config/gcloud", ".azure"].map { PathSpec(h($0), prefix: true) }
        return Protection(
            id: "devSecrets", title: "SSH keys & cloud credentials",
            summary: "Shell tools can't read SSH private keys, AWS/GCP/Azure/kube/docker/GitHub/npm credentials",
            enforcement: e,
            fileRules: [FileRule(paths: keys + files + dirs, processes: Catalog.livingOffTheLand, kind: .denied, access: .readWrite)])
    }

    func walletsProtection(_ e: Enforcement) -> Protection {
        let lib = "Library/Application Support/"
        let dirs = [lib + "Exodus", lib + "atomic", lib + "Ledger Live", lib + "Electrum", ".electrum",
                    lib + "Bitcoin/wallets", lib + "Guarda", lib + "Coinomi"].map { PathSpec(h($0), prefix: true) }
        return Protection(
            id: "wallets", title: "Crypto wallets",
            summary: "Shell tools can't read desktop wallet data",
            enforcement: e,
            fileRules: [FileRule(paths: dirs, processes: Catalog.livingOffTheLand, kind: .denied, access: .readWrite)])
    }

    /// Dotfiles are also listed by their real path: Endpoint Security reports the resolved path.
    func resolved(_ paths: [String]) -> [PathSpec] {
        var out: [String] = []
        for p in paths {
            out.append(p)
            // Only dotfiles in the home folder are commonly symlinked; leave other apps' folders alone.
            if p.hasPrefix(h("Library") + "/") { continue }
            let real = (p as NSString).resolvingSymlinksInPath
            if real != p { out.append(real) }
        }
        var seen = Set<String>()
        return out.filter { seen.insert($0).inserted }.map { PathSpec($0) }
    }

    func dotfilesProtection(_ e: Enforcement) -> Protection {
        let files = [".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".profile",
                     ".config/fish/config.fish", ".gitconfig", ".config/git/config", ".ssh/config",
                     ".ssh/authorized_keys", ".ssh/rc", ".curlrc", ".config/pip/pip.conf"].map(h)
        return Protection(
            id: "dotfiles", title: "Shell & git config",
            summary: "Only your editors can change .zshrc, .zshenv, .gitconfig, ~/.ssh/config and similar",
            enforcement: e,
            fileRules: [FileRule(paths: resolved(files), processes: editorMatchers(), kind: .onlyAllowed, access: .writeOnly)])
    }

    func agentConfigProtection(_ e: Enforcement) -> Protection {
        let files = [".cursor/mcp.json", ".claude/settings.json", ".codex/config.toml", ".gemini/settings.json",
                     ".codeium/windsurf/mcp_config.json", ".vscode/mcp.json",
                     "Library/Application Support/Claude/claude_desktop_config.json",
                     "Library/Application Support/Code/User/mcp.json"].map(h)
        var writers = editorMatchers()
        if let t = teamIDOfApp("/Applications/Claude.app") { writers.append(ProcessMatcher(label: "Claude", teamID: t)) }
        writers.append(ProcessMatcher(label: "Claude Code", teamID: "Q6L2SF6YDW", signingID: "com.anthropic.claude-code"))
        return Protection(
            id: "agentConfig", title: "AI agent & MCP config",
            summary: "Only editors and agent apps can change MCP servers and agent hooks",
            enforcement: e,
            fileRules: [FileRule(paths: resolved(files) + [PathSpec(h(".claude/hooks"), prefix: true)],
                                 processes: writers, kind: .onlyAllowed, access: .writeOnly)])
    }

    func launchAgentsProtection(_ e: Enforcement) -> Protection {
        Protection(
            id: "launchAgents", title: "Login persistence",
            summary: "Writes to ~/Library/LaunchAgents",
            enforcement: e,
            fileRules: [FileRule(paths: [PathSpec(h("Library/LaunchAgents"), prefix: true)],
                                 processes: [], kind: .onlyAllowed, access: .writeOnly)])
    }

    func toolchainProtection(_ e: Enforcement) -> Protection {
        var paths = [PathSpec(h(".pyenv/libexec"), prefix: true), PathSpec(h(".pyenv/bin"), prefix: true)]
        for prefix in ["/opt/homebrew", "/usr/local"] where fileExists(prefix + "/Cellar/pyenv") {
            paths.append(PathSpec(prefix + "/Cellar/pyenv/*/libexec", prefix: true))
        }
        return Protection(
            id: "toolchain", title: "Toolchain shims",
            summary: "Writes to pyenv's libexec and bin",
            enforcement: e,
            fileRules: [FileRule(paths: paths, processes: [], kind: .onlyAllowed, access: .writeOnly)])
    }

    func lureProtection(_ e: Enforcement) -> Protection {
        let shells = ["com.apple.zsh", "com.apple.bash", "com.apple.sh", "com.apple.dash"]
        return Protection(
            id: "lures", title: "Pasted install lures",
            summary: "Blocks fake password dialogs, and shell commands that decode hidden payloads or strip quarantine",
            enforcement: e,
            execRules: [
                ExecRule(platformSigningIDs: ["com.apple.osascript"],
                         condition: .any([
                             .anyArgContains(["hidden answer"]),
                             .all([.anyArgContains(["display dialog"]), .anyArgContains(["password", "Password", "PASSWORD"])]),
                         ]),
                         message: "Blocked a script asking for your password"),
                ExecRule(platformSigningIDs: shells,
                         condition: .anyArgContains(["hidden answer", "com.apple.quarantine", "base64 -d", "base64 -D",
                                                     "base64 --decode", "base64 -di"]),
                         message: "This command decodes a hidden payload or disables Gatekeeper"),
                ExecRule(platformSigningIDs: ["com.apple.xattr"],
                         condition: .any([
                             .all([.anyArgContains(["com.apple.quarantine"]), .flagContains(prefix: "-", chars: ["d"])]),
                             .flagContains(prefix: "-", chars: ["c"]),
                         ]),
                         message: "Removing quarantine disables Gatekeeper checks for this file"),
            ])
    }

    // MARK: - Policy

    /// What each protection does while Yikes is on. Fixed: Block where the allowed accessors
    /// are known, Watch where legitimate writers are too varied to list.
    public static let enforcement: [String: Enforcement] = [
        "lures": .enforce, "browsers": .enforce, "keychain": .enforce, "devSecrets": .enforce,
        "wallets": .enforce, "dotfiles": .enforce, "agentConfig": .audit, "launchAgents": .audit,
        "toolchain": .audit,
    ]

    /// The built-in rules for this home folder, plus apps the user allowed from block alerts.
    public func policy(allowed: [String: [ProcessMatcher]] = [:]) -> Policy {
        func e(_ id: String) -> Enforcement { Catalog.enforcement[id] ?? .audit }
        var protections = [
            lureProtection(e("lures")),
            browserProtection(e("browsers")),
            keychainProtection(e("keychain")),
            devSecretsProtection(e("devSecrets")),
            walletsProtection(e("wallets")),
            dotfilesProtection(e("dotfiles")),
            agentConfigProtection(e("agentConfig")),
            launchAgentsProtection(e("launchAgents")),
            toolchainProtection(e("toolchain")),
        ]
        for i in protections.indices {
            guard let extra = allowed[protections[i].id], !extra.isEmpty else { continue }
            for r in protections[i].fileRules.indices where protections[i].fileRules[r].kind == .onlyAllowed {
                protections[i].fileRules[r].processes += extra
            }
        }
        return Policy(protections: protections)
    }
}

/// Code-signature lookups are slow enough to matter when the UI rebuilds the policy.
final class TeamCache: @unchecked Sendable {
    private var values: [String: String?] = [:]
    private let lock = NSLock()

    func get(_ key: String, compute: () -> String?) -> String? {
        lock.lock()
        if let v = values[key] { lock.unlock(); return v }
        lock.unlock()
        let v = compute()
        lock.lock(); values[key] = v; lock.unlock()
        return v
    }
}
