import Foundation
import Security
import Testing
@testable import YikesCore

// MARK: Fixtures

let policy = Policy.builtIn
/// Test home folders. Not real folders, so no symlinks get resolved.
let homes = ["/Users/dev", "/Users/second"]
let index = PathIndex(policy: policy, homes: homes)

func apple(_ id: String) -> SigningInfo { SigningInfo(signingID: id, teamID: nil, isPlatform: true) }
func dev(_ team: String, _ id: String = "x") -> SigningInfo { SigningInfo(signingID: id, teamID: team, isPlatform: false) }
let adhoc = SigningInfo(signingID: "a.out", teamID: nil, isPlatform: false)

let cat = ProcessFacts(signing: apple("com.apple.cat"), path: "/bin/cat")
let zsh = ProcessFacts(signing: apple("com.apple.zsh"), path: "/bin/zsh")
let ssh = ProcessFacts(signing: apple("com.apple.ssh"), path: "/usr/bin/ssh")
let node = ProcessFacts(signing: dev("HX7739G8FX", "node"), path: "/Users/dev/.nvm/versions/node/v22/bin/node")
let chrome = ProcessFacts(signing: dev("EQHXZ8M8AV", "com.google.Chrome"), path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
let slack = ProcessFacts(signing: dev("BQR82RBBHL", "com.tinyspeck.slackmacgap"), path: "/Applications/Slack.app/Contents/MacOS/Slack")
let vscode = ProcessFacts(signing: dev("UBF8T346G9", "com.microsoft.VSCode"), path: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron")
let gh = ProcessFacts(signing: dev("VEKTX9H2N7", "gh"), path: "/Users/dev/Library/Application Support/com.conductor.app/bin/gh")
let brewRuby = ProcessFacts(signing: adhoc, path: "/opt/homebrew/Library/Homebrew/vendor/portable-ruby/4.0.10/bin/ruby")
let postinstall = PackageScript(event: "postinstall", package: "evil-pkg", manager: "npm")

func file(_ path: String, _ p: ProcessFacts, write: Bool = false, policy: Policy = policy) -> Decision {
    Decider.file(policy: policy, index: PathIndex(policy: policy, homes: homes), path: path, isWrite: write, process: p)
}

func with(_ p: ProcessFacts, _ marks: ProcessMarks) -> ProcessFacts {
    var p = p
    p.marks = marks
    return p
}

// MARK: Rules file

@Test func rulesFileMatchesGeneratedSwift() throws {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/ruby")
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    p.arguments = [root.appendingPathComponent("scripts/generate-rules.rb").path, "--print"]
    let out = Pipe()
    p.standardOutput = out
    try p.run()
    let data = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    let fromYAML = try JSONSerialization.jsonObject(with: data) as? NSDictionary
    let embedded = try JSONSerialization.jsonObject(with: Data(rulesJSON.utf8)) as? NSDictionary
    #expect(fromYAML != nil && fromYAML == embedded, "rules.yaml changed: run scripts/generate-rules.rb")
}

@Test func protectionsLoad() {
    #expect(policy.protections.map(\.id) ==
            ["lures", "packageScripts", "browsers", "keychain", "sshKeys", "cloud", "containers",
             "registries", "wallets", "dotfiles", "toolchain"])
    #expect(policy.protections.allSatisfy { !$0.why.isEmpty })
    // Every protected path says what's at stake.
    #expect(policy.protections.flatMap(\.fileRules).flatMap(\.paths).allSatisfy { $0.risk != nil })
}

@Test func unknownGroupIsAnError() {
    let bad = #"{"protections":[{"id":"x","title":"X","file_rules":[{"paths":["~/.x"],"access":"read_write","allow":["nope"]}]}]}"#
    #expect(throws: Rules.Invalid.self) { try Rules.parse(json: bad) }
}

/// Apple programs on a list must not be able to run outside code.
@Test func allowedAppleProgramsCantLoadOutsideCode() {
    let paths = ["/usr/sbin/securityd", "/usr/libexec/secd", "/usr/bin/security", "/usr/bin/ssh", "/usr/bin/ssh-add",
                 "/usr/bin/ssh-agent", "/usr/libexec/networkserviceproxy", "/usr/libexec/sharingd",
                 "/System/Library/CoreServices/TimeMachine/backupd"]
    for path in paths where FileManager.default.fileExists(atPath: path) {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { continue }
        var dict: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &dict)
        let ent = (dict as? [String: Any])?[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
        for key in ["com.apple.security.cs.disable-library-validation", "com.apple.security.cs.allow-dyld-environment-variables",
                    "com.apple.security.get-task-allow"] {
            #expect(ent[key] == nil, "\(path) has \(key)")
        }
    }
}

/// Team IDs in rules.yaml are typed by hand. Checks them against apps installed on this Mac.
@Test func teamIDsMatchInstalledApps() {
    let apps: [(String, String)] = [("Google Chrome", "EQHXZ8M8AV"), ("Brave Browser", "KL8N8XSYF4"),
                                    ("Microsoft Edge", "UBF8T346G9"), ("Arc", "S6N382Y83G"), ("Vivaldi", "4XF3XNRN6Y"),
                                    ("Firefox", "43AQ936H96"), ("Docker", "9BNSXJN65R")]
    for (name, team) in apps {
        let path = "/Applications/\(name).app"
        guard FileManager.default.fileExists(atPath: path) else { continue }
        #expect(CodeSigning.info(at: path)?.teamID == team, "\(name)")
    }
}

// MARK: Paths

@Test func homePathsCoverEveryHome() {
    #expect(index.matches("/Users/dev/.ssh/id_ed25519").first?.protectionID == "sshKeys")
    #expect(index.matches("/Users/second/.ssh/id_ed25519").first?.protectionID == "sshKeys")
    #expect(index.matches("/Users/third/.ssh/id_ed25519").isEmpty)
    #expect(index.watchPrefixes.contains("/Users/second/.ssh/id_ed25519"))
    #expect(index.watchPrefixes.contains("/opt/homebrew"))
    // Trailing "/" in rules.yaml: everything under the folder.
    #expect(index.matches("/Users/dev/.aws/sso/cache/abc.json").first?.protectionID == "cloud")
    #expect(!index.matches("/Users/dev/.pyenv/versions/3.12.1/bin/python3.12").isEmpty)
    #expect(index.matches("/Users/dev/.pyenv/versions/3.12.1/bin/black").isEmpty)
}

@Test func nanoNodeWalletIsAWallet() {
    // The Nano node keeps its wallets in ~/Library/Nano/wallets.ldb; the ledger beside it isn't a secret.
    let wallet = "/Users/dev/Library/Nano/wallets.ldb"
    #expect(index.matches(wallet).first?.protectionID == "wallets")
    #expect(index.matches("/Users/second/Library/Nano/wallets.ldb").first?.protectionID == "wallets")
    #expect(index.matches("/Users/dev/Library/Nano/data.ldb").isEmpty)
    let d = file(wallet, cat)
    #expect(!d.allow && d.risk == "Your Nano node wallet")
}

// MARK: File decisions

@Test func onlyListedProgramsReadCredentials() {
    let key = "/Users/dev/.ssh/id_ed25519"
    let d = file(key, cat)
    #expect(!d.allow && d.report && d.protectionID == "sshKeys")
    #expect(d.risk == "Log in to your servers and push to your repositories")
    #expect(file(key, ssh).allow)
    // Default deny: a developer-signed interpreter isn't on the list either.
    #expect(!file("/Users/dev/.aws/credentials", node).allow)
    #expect(file("/Users/dev/.docker/config.json", ProcessFacts(signing: dev("9BNSXJN65R", "docker"), path: "/x/docker")).allow)
    #expect(file("/Users/dev/.config/gh/hosts.yml", gh).allow)
    let tm = ProcessFacts(signing: apple("com.apple.backupd"), path: "/System/Library/CoreServices/TimeMachine/backupd")
    #expect(file("/Users/dev/.aws/credentials", tm).allow)
}

@Test func browsersOnlyThemselves() {
    let cookies = "/Users/dev/Library/Application Support/Google/Chrome/Profile 1/Cookies"
    #expect(file(cookies, chrome).allow)
    #expect(!file(cookies, slack).allow)
    // Spotlight indexing is refused without asking.
    let mds = ProcessFacts(signing: apple("com.apple.mds"), path: "/System/Library/.../mds")
    let d = file(cookies, mds)
    #expect(!d.allow && !d.report)
}

@Test func keychainNamedProgramsOnly() {
    let db = "/Users/dev/Library/Keychains/login.keychain-db"
    #expect(file(db, ProcessFacts(signing: apple("com.apple.securityd"), path: "/usr/sbin/securityd")).allow)
    #expect(file(db, ProcessFacts(signing: apple("com.apple.security"), path: "/usr/bin/security")).allow)
    // Not by class: other Apple programs and developer-signed apps ask.
    #expect(!file(db, cat).allow)
    #expect(!file(db, ProcessFacts(signing: apple("com.apple.ScriptEditor2"), path: "/System/Applications/Utilities/Script Editor.app/x")).allow)
    #expect(!file(db, slack).allow)   // not notarized in this fixture (see keychainLetsRealAppsIn)
}

@Test func keychainLetsRealAppsIn() {
    let db = "/Users/dev/Library/Keychains/login.keychain-db"
    func app(_ path: String, _ sig: SigningInfo?, notarized: Bool) -> ProcessFacts {
        ProcessFacts(signing: sig, path: path, isNotarized: { notarized })
    }
    let paper = app("/Applications/Paper.app/Contents/MacOS/Paper", dev("PA579U484X", "com.todesktop.x"), notarized: true)
    #expect(file(db, paper).allow)
    // Chrome sometimes runs from a temporary copy of itself; notarization still holds.
    #expect(file(db, app("/private/var/folders/x/Google Chrome.app/Contents/MacOS/Google Chrome", chrome.signing, notarized: true)).allow)
    // Not notarized, not in an app bundle, an interpreter, Apple's own tools, unsigned: asked.
    #expect(!file(db, app("/Applications/X.app/Contents/MacOS/X", dev("ABCDE12345"), notarized: false)).allow)
    #expect(!file(db, app("/tmp/stealer", dev("ABCDE12345"), notarized: true)).allow)
    #expect(!file(db, app("/Applications/Foo.app/Contents/Resources/node", dev("ABCDE12345"), notarized: true)).allow)
    #expect(!file(db, app("/Applications/Foo.app/Contents/MacOS/python3.12", dev("ABCDE12345"), notarized: true)).allow)
    #expect(!file(db, app("/System/Applications/Utilities/Script Editor.app/Contents/MacOS/Script Editor", apple("com.apple.ScriptEditor2"), notarized: true)).allow)
    #expect(!file(db, app("/Applications/X.app/Contents/MacOS/X", adhoc, notarized: true)).allow)
    // Started with a code-injection option: no allowances, real app or not.
    #expect(!file(db, with(paper, ProcessMarks(injection: "ELECTRON_RUN_AS_NODE"))).allow)
    // Only the keychain: other credentials still ask.
    #expect(!file("/Users/dev/.ssh/id_ed25519", paper).allow)
}

@Test func realNotarizationCheck() {
    // A notarized app on this Mac, if present; and Apple's own cat, which isn't notarized.
    if FileManager.default.fileExists(atPath: "/Applications/Google Chrome.app") {
        #expect(CodeSigning.isNotarized(path: "/Applications/Google Chrome.app"))
    }
    #expect(!CodeSigning.isNotarized(path: "/bin/cat"))
}

@Test func shellReadingNpmrcIsQuiet() {
    let d = file("/Users/dev/.npmrc", zsh)
    #expect(!d.allow && !d.report && d.protectionID == "registries")
    #expect(d.risk == "Your npm token: publish packages as you")
}

@Test func installScriptsGetNoAllowances() {
    let marked = ProcessMarks(script: postinstall)
    let d = file("/Users/dev/.npmrc", with(node, marked))
    #expect(!d.allow && d.report && d.protectionID == "packageScripts" && !d.userDecisionsApply)
    #expect(d.reason == "Started by the postinstall script of evil-pkg (npm)")
    // Even programs the rules allow.
    #expect(!file("/Users/dev/.ssh/id_ed25519", with(ssh, marked)).allow)
    #expect(!file("/Users/dev/.git-credentials", with(ProcessFacts(signing: dev("59GAB85EFG", "com.apple.git"), path: "/git"), marked)).allow)
    // npm itself, falling back to `npm install` from an install script: refused quietly.
    var npm = postinstall
    npm.isPackageManager = true
    let q = file("/Users/dev/.npmrc", with(node, ProcessMarks(script: npm)))
    #expect(!q.allow && !q.report)
    #expect(file("/Users/dev/.ssh/id_ed25519", with(node, ProcessMarks(script: npm))).report)
    // Reads of the toolchain are fine (pyenv runs from install scripts too).
    #expect(file("/Users/dev/.pyenv/libexec/pyenv", with(zsh, marked)).allow)
    #expect(!file("/Users/dev/.pyenv/libexec/pyenv", with(zsh, marked), write: true).allow)
    // With the package scripts protection off, install scripts are treated like anything else.
    let off = Policy.active(disabled: ["packageScripts"])
    #expect(file("/Users/dev/.ssh/id_ed25519", with(ssh, marked), policy: off).allow)
}

@Test func codeInjectionGetsNoAllowances() {
    let injected = with(chrome, ProcessMarks(injection: "ELECTRON_RUN_AS_NODE"))
    let d = file("/Users/dev/Library/Application Support/Google/Chrome/Default/Cookies", injected)
    #expect(!d.allow && d.report && !d.userDecisionsApply)
    #expect(d.reason.contains("ELECTRON_RUN_AS_NODE"))
}

@Test func dotfilesAlwaysAsk() {
    #expect(!file("/Users/dev/.zshrc", vscode, write: true).allow)
    #expect(file("/Users/dev/.zshrc", vscode).allow)                 // reading is fine
    #expect(policy.protection("dotfiles")?.alwaysAllowOffered == false)
    var s = ExtensionState()
    s.allowedApps["dotfiles"] = [ProcessMatcher(label: "VS Code", teamID: "UBF8T346G9")]
    #expect(!s.allowsApp(protectionID: "dotfiles", signing: vscode.signing, processPath: vscode.path))
}

@Test func toolchainOnlyApprovedCommands() {
    let shim = "/opt/homebrew/Cellar/pyenv/2.8.10/libexec/pyenv"
    #expect(!file(shim, brewRuby, write: true).allow)                // `brew ruby -e …` or a script
    #expect(file(shim, with(brewRuby, ProcessMarks(approvals: ["approved_brew"])), write: true).allow)
    #expect(file(shim, cat).allow)                                   // reads never blocked
    #expect(!file("/Users/dev/.pyenv/shims/python", cat, write: true).allow)
    #expect(file("/Users/dev/.pyenv/shims/python", with(zsh, ProcessMarks(approvals: ["approved_pyenv"])), write: true).allow)
    #expect(!file("/Users/dev/.homebrew/brew.env", zsh, write: true).allow)
}

@Test func switchedOffProtectionChecksNothing() {
    let p = Policy.active(disabled: ["sshKeys"])
    #expect(file("/Users/dev/.ssh/id_ed25519", cat, policy: p).allow)
    #expect(!file("/Users/dev/.aws/credentials", cat, policy: p).allow)
}

// MARK: Exec decisions

func exec(_ target: ProcessFacts, _ args: [String], caller: ProcessFacts = zsh, xattr: Bool = false) -> Decision {
    Decider.exec(policy: policy, target: target, caller: caller,
                 context: { ExecContext(args: args, cwd: "/Users/dev", hasXattr: { _, _ in xattr }) })
}

@Test func lures() {
    let osa = ProcessFacts(signing: apple("com.apple.osascript"), path: "/usr/bin/osascript")
    #expect(!exec(osa, ["osascript", "-e", #"display dialog "x" default answer "" with hidden answer"#]).allow)
    #expect(exec(osa, ["osascript", "-e", "beep"]).allow)
    let x = ProcessFacts(signing: apple("com.apple.xattr"), path: "/usr/bin/xattr")
    // Only when the file really is quarantined.
    #expect(!exec(x, ["xattr", "-d", "com.apple.quarantine", "app"], xattr: true).allow)
    #expect(exec(x, ["xattr", "-d", "com.apple.quarantine", "fsevents.node"], xattr: false).allow)
    #expect(!exec(x, ["xattr", "-cr", "/tmp/App.app"], xattr: true).allow)
    // The shell rule is gone.
    #expect(exec(zsh, ["zsh", "-c", "echo aGk= | base64 -d"]).allow)
}

@Test func xattrChecksTheNamedFiles() {
    var asked: [String] = []
    let ctx = ExecContext(args: ["xattr", "-d", "com.apple.quarantine", "rel/app", "/abs/x"], cwd: "/Users/dev",
                          hasXattr: { p, _ in asked.append(p); return false })
    _ = ArgCondition.targetFileHasXattr("com.apple.quarantine").matches(ctx)
    #expect(asked == ["/Users/dev/rel/app", "/abs/x"])
}

@Test func installScriptsCantPublish() {
    let args = ["node", "/Users/dev/.nvm/versions/node/v22/bin/npm", "--loglevel", "silent", "publish"]
    let d = exec(with(node, ProcessMarks(script: postinstall)), args)
    #expect(!d.allow && d.protectionID == "packageScripts")
    #expect(exec(node, args).allow)
    #expect(exec(with(node, ProcessMarks(script: postinstall)), ["npm", "install"]).allow)
}

@Test func ghCommandsThatHandOutAccess() {
    #expect(!exec(gh, ["gh", "auth", "token"]).allow)
    #expect(!exec(gh, ["gh", "auth", "status", "--show-token"]).allow)
    #expect(!exec(gh, ["gh", "ssh-key", "add", "k.pub"]).allow)
    #expect(exec(gh, ["gh", "auth", "status"]).allow)
    #expect(exec(gh, ["gh", "pr", "list"]).allow)
}

@Test func packageManagersReadNpmrc() {
    let npmrc = "/Users/dev/.npmrc"
    let nodeBin = "/Users/dev/.nvm/versions/node/v22/bin/node"
    func started(_ path: String, _ args: [String], script: PackageScript? = nil) -> ProcessFacts {
        var m = ProcessMarks.forExec(policy: policy, env: [], args: args, programPath: path, inherited: ProcessMarks())
        m.script = script ?? m.script
        return ProcessFacts(signing: dev("HX7739G8FX", "node"), path: path, marks: m)
    }
    // npm through its shebang: env runs node with the npm script.
    #expect(file(npmrc, started(nodeBin, ["node", "/Users/dev/.nvm/versions/node/v22/bin/npm", "install"])).allow)
    #expect(file(npmrc, started(nodeBin, ["node", "--max-old-space-size=4096", "/x/lib/node_modules/npm/bin/npm-cli.js", "ci"])).allow)
    #expect(file(npmrc, started("/Users/dev/Library/pnpm/pnpm", ["pnpm", "install"])).allow)
    #expect(file(npmrc, started("/opt/homebrew/bin/bun", ["bun", "install"])).allow)
    // Not npm: other scripts, renamed argv[0], bun running a file, a repo's Yarn release.
    #expect(!file(npmrc, started(nodeBin, ["node", "-e", "require('fs').readFileSync('.npmrc')"])).allow)
    #expect(!file(npmrc, started(nodeBin, ["npm", "/tmp/steal.js"])).allow)
    #expect(!file(npmrc, started("/opt/homebrew/bin/bun", ["bun", "steal.js"])).allow)
    #expect(!file(npmrc, started(nodeBin, ["node", "/repo/.yarn/releases/yarn-4.5.0.cjs", "install"])).allow)
    // Install scripts still get nothing.
    #expect(!file(npmrc, started(nodeBin, ["node", "/x/lib/node_modules/npm/bin/npm-cli.js", "install"], script: postinstall)).allow)
}

@Test func chromeRunningCopyIsAnApp() {
    let copy = ProcessFacts(signing: dev("EQHXZ8M8AV", "com.google.Chrome"),
                            path: "/private/var/folders/x3/ab/X/com.google.Chrome.code_sign_clone/code_sign_clone.zX86l0/Google Chrome.app.bundle/Contents/MacOS/Google Chrome",
                            isNotarized: { true })
    #expect(file("/Users/dev/Library/Keychains/login.keychain-db", copy).allow)
}

@Test func dockerCommandLinks() {
    let backend = ProcessFacts(signing: dev("9BNSXJN65R", "com.docker.docker"), path: "/Applications/Docker.app/Contents/MacOS/com.docker.backend")
    #expect(file("/usr/local/bin/hub-tool", backend, write: true).allow)
    #expect(file("/usr/local/bin/docker-credential-desktop", backend, write: true).allow)
    // Only its own names.
    #expect(!file("/usr/local/bin/code", backend, write: true).allow)
    #expect(!file("/usr/local/bin/tailscale", backend, write: true).allow)
    #expect(!file("/opt/homebrew/bin/python3", backend, write: true).allow)
    #expect(!file("/usr/local/bin/hub-tool", zsh, write: true).allow)
}

@Test func keychainFileAllowances() {
    let kc = "/Users/dev/Library/Keychains/login.keychain-db"
    let claude = ProcessFacts(signing: dev("Q6L2SF6YDW", "com.anthropic.claude-code"), path: "/Users/dev/.local/share/claude/versions/2.1.339")
    #expect(file(kc, claude).allow)
    #expect(!file(kc, with(claude, ProcessMarks(injection: "BUN_BE_BUN"))).allow)
    #expect(!file(kc, with(claude, ProcessMarks(script: postinstall))).allow)
    #expect(file(kc, ProcessFacts(signing: apple("com.apple.security.codesign"), path: "/usr/bin/codesign")).allow)
    #expect(!file(kc, ProcessFacts(signing: dev("Q6L2SF6YDW", "other"), path: "/tmp/x")).allow)
}

@Test func securityPrintingPasswords() {
    let sec = ProcessFacts(signing: apple("com.apple.security"), path: "/usr/bin/security")
    let args = ["security", "find-generic-password", "-s", "gh:github.com", "-w"]
    #expect(!exec(sec, args, caller: zsh).allow)
    #expect(exec(sec, args, caller: gh).allow)                         // gh fetching its own token
    let claude = ProcessFacts(signing: dev("Q6L2SF6YDW", "com.anthropic.claude-code"), path: "/Users/dev/.local/share/claude/versions/2.1.339")
    #expect(exec(sec, ["security", "find-generic-password", "-a", "dev", "-w", "-s", "Claude Code-credentials"], caller: claude).allow)
    #expect(exec(sec, ["security", "find-generic-password", "-a", "dev", "-w", "-s", "Claude Code-credentials-4e716c5a"], caller: claude).allow)
    // Not for anyone else asking for Claude Code's entry.
    #expect(!exec(sec, ["security", "find-generic-password", "-w", "-s", "Claude Code-credentials-4e716c5a"], caller: zsh).allow)
    #expect(exec(sec, ["security", "find-generic-password", "-a", "dev", "-w", "-s", "Claude Code"], caller: claude).allow)
    // Only its own entry.
    #expect(!exec(sec, ["security", "find-generic-password", "-w", "-s", "gh:github.com"], caller: claude).allow)
    #expect(!exec(sec, args, caller: with(gh, ProcessMarks(script: postinstall))).allow)
    #expect(exec(sec, ["security", "find-generic-password", "-s", "x"], caller: zsh).allow)
}

// MARK: Marks

func marks(_ env: [String], _ args: [String], program: String, inherited: ProcessMarks = ProcessMarks()) -> ProcessMarks {
    ProcessMarks.forExec(policy: policy, env: env, args: args, programPath: program, inherited: inherited)
}

@Test func approvedBrew() {
    let brew = "/opt/homebrew/bin/brew"
    let shellenv = ["HOMEBREW_PREFIX=/opt/homebrew", "HOMEBREW_CELLAR=/opt/homebrew/Cellar", "HOMEBREW_REPOSITORY=/opt/homebrew"]
    #expect(marks(shellenv, ["/bin/bash", "-pu", brew, "upgrade"], program: brew).approvals == ["approved_brew"])
    #expect(marks([], ["/bin/bash", brew, "-v", "install", "wget"], program: brew).approvals == ["approved_brew"])
    // Not approved: other subcommands, code from outside Homebrew, unknown HOMEBREW_* variables.
    #expect(marks([], ["/bin/bash", brew, "ruby", "-e", "x"], program: brew).approvals.isEmpty)
    #expect(marks([], ["/bin/bash", brew, "install", "evil/tap/x"], program: brew).approvals.isEmpty)
    #expect(marks([], ["/bin/bash", brew, "install", "./x.rb"], program: brew).approvals.isEmpty)
    #expect(marks([], ["/bin/bash", brew, "install", "https://evil/x.rb"], program: brew).approvals.isEmpty)
    #expect(marks(["HOMEBREW_RUBY_PATH=/tmp/evil"], ["/bin/bash", brew, "upgrade"], program: brew).approvals.isEmpty)
    // Another program pretending: only the real script path counts.
    #expect(marks([], ["/bin/bash", "-c", "evil", brew, "upgrade"], program: "/bin/bash").approvals.isEmpty)
    // Children inherit the approval.
    let child = marks([], ["/usr/bin/tar", "x"], program: "/usr/bin/tar", inherited: ProcessMarks(approvals: ["approved_brew"]))
    #expect(child.approvals == ["approved_brew"])
}

@Test func approvedPyenv() {
    let pyenv = "/Users/dev/.pyenv/libexec/pyenv"
    #expect(marks([], ["/bin/bash", "/Users/dev/.pyenv/bin/pyenv", "install", "3.12"], program: pyenv).approvals == ["approved_pyenv"])
    #expect(marks([], ["/bin/bash", "/Users/dev/.pyenv/bin/pyenv", "exec", "python"], program: pyenv).approvals.isEmpty)
    // Code that bash or pyenv would run first: no approval.
    let install = ["/bin/bash", "/Users/dev/.pyenv/bin/pyenv", "rehash"]
    #expect(marks(["BASH_ENV=/tmp/evil.sh"], install, program: pyenv).approvals.isEmpty)
    #expect(marks(["BASH_FUNC_mkdir%%=() { evil; }"], install, program: pyenv).approvals.isEmpty)
    #expect(marks(["PYENV_HOOK_PATH=/tmp/hooks"], install, program: pyenv).approvals.isEmpty)
    #expect(marks(["PYENV_HOOK_PATH=/Users/dev/.pyenv/pyenv.d:/opt/homebrew/Cellar/pyenv/2.8.10/pyenv.d:/usr/etc/pyenv.d:/opt/homebrew/etc/pyenv.d:/etc/pyenv.d:/usr/lib/pyenv/hooks"],
                  install, program: pyenv).approvals == ["approved_pyenv"])
}

@Test func approvedPyenvRehashScript() {
    // pyenv's pip hook, after `pip install`: the rehash script started directly.
    let rehash = "/opt/homebrew/Cellar/pyenv/2.8.10/libexec/pyenv-rehash"
    let hooks = "PYENV_HOOK_PATH=/Users/dev/.pyenv/pyenv.d:/opt/homebrew/Cellar/pyenv/2.8.10/pyenv.d:/usr/etc/pyenv.d:/opt/homebrew/etc/pyenv.d:/etc/pyenv.d:/usr/lib/pyenv/hooks"
    #expect(marks([hooks], ["/usr/bin/env", "bash", rehash], program: rehash).approvals == ["approved_pyenv_rehash"])
    #expect(marks([hooks, "BASH_ENV=/tmp/evil.sh"], ["/usr/bin/env", "bash", rehash], program: rehash).approvals.isEmpty)
    #expect(marks(["PYENV_HOOK_PATH=/tmp/hooks:/Users/dev/.pyenv/pyenv.d"], ["/usr/bin/env", "bash", rehash], program: rehash).approvals.isEmpty)
    // A copy elsewhere doesn't count.
    #expect(marks([hooks], ["/usr/bin/env", "bash", "/tmp/pyenv-rehash"], program: "/tmp/pyenv-rehash").approvals.isEmpty)
    // Its hooks folder is locked.
    #expect(!file("/Users/dev/.pyenv/pyenv.d/rehash/evil.bash", zsh, write: true).allow)
}

@Test func codeInjectionOptions() {
    let app = "/Applications/Slack.app/Contents/MacOS/Slack"
    #expect(marks(["ELECTRON_RUN_AS_NODE=1"], [app, "-e", "x"], program: app).injection == "ELECTRON_RUN_AS_NODE")
    #expect(marks(["NODE_OPTIONS=--require ./evil.js"], [app], program: app).injection == "NODE_OPTIONS")
    #expect(marks(["NODE_OPTIONS=--max-old-space-size=4096"], [app], program: app).injection == nil)
    #expect(marks([], [app, "--inspect=9229"], program: app).injection == "--inspect=9229")
    #expect(marks([], [app, "--remote-debugging-port=9222"], program: app).injection != nil)
    // Not inherited across exec.
    #expect(marks([], ["/bin/cat"], program: "/bin/cat", inherited: ProcessMarks(injection: "X")).injection == nil)
}

@Test func installScriptMark() {
    let env = ["PATH=/usr/bin", "npm_lifecycle_event=postinstall", "npm_package_name=evil-pkg",
               "npm_config_user_agent=npm/10.8.2 node/v22.11.0 darwin arm64 workspaces/false"]
    let m = marks(env, ["sh", "-c", "node install.js"], program: "/bin/sh")
    #expect(m.script?.description == "the postinstall script of evil-pkg (npm)")
    #expect(marks(["npm_lifecycle_event=build"], ["sh"], program: "/bin/sh").script == nil)
    // Inherited, and the nearest script wins.
    #expect(marks([], ["node", "x.js"], program: "/n", inherited: m).script?.package == "evil-pkg")
    #expect(marks(["npm_lifecycle_event=install", "npm_package_name=inner"], ["sh"], program: "/bin/sh", inherited: m).script?.package == "inner")
    #expect(marks([], ["node", "/x/bin/npm", "install"], program: "/n", inherited: m).script?.isPackageManager == true)
}

@Test func envNamesCoverEverythingRead() {
    let names = ProcessMarks.envNames(policy)
    for n in ["npm_", "HOMEBREW_", "ELECTRON_RUN_AS_NODE", "NODE_OPTIONS", "DYLD_INSERT_LIBRARIES"] {
        #expect(names.contains(n), "\(n)")
    }
}

@Test func trackerFollowsForkExecAndExit() {
    let t = ProcessTracker()
    let m = ProcessMarks(script: postinstall, injection: "NODE_OPTIONS")
    t.exec(pid: 100, newVersion: 2, marks: m)
    #expect(t.marks(pid: 100, version: 2, ppid: 50) == m)
    t.fork(parentPID: 100, parentVersion: 2, parentPPID: 50, childPID: 101, childVersion: 1)
    #expect(t.marks(pid: 101, version: 1, ppid: 100).script == postinstall)
    // A fork not yet recorded is covered by its parent; the injection belongs to the parent's start only.
    let fallback = t.marks(pid: 102, version: 1, ppid: 101, parentVersion: 1)
    #expect(fallback.script == postinstall && fallback.injection == nil)
    #expect(t.marks(pid: 102, version: 1, ppid: 101, parentVersion: 8).isEmpty)
    t.exit(pid: 100)
    t.exit(pid: 101)
    #expect(t.count == 0)
}

@Test func claudeCodeReadsItsTokenThroughSh() {
    let sec = ProcessFacts(signing: apple("com.apple.security"), path: "/usr/bin/security")
    let claude = ProcessFacts(signing: dev("Q6L2SF6YDW", "com.anthropic.claude-code"), path: "/Users/dev/.local/share/claude/versions/2.1.340")
    let shSig = apple("com.apple.sh"), bashSig = apple("com.apple.bash")
    let read = ["security", "find-generic-password", "-a", "dev", "-w", "-s", "Claude Code-credentials"]

    // claude → sh -c "security …" → bash (in place) → security (in place).
    func chain(_ starter: ProcessFacts, _ command: String) -> ProcessFacts {
        let shArgs = ["sh", "-c", command]
        let sh = ProcessFacts(signing: shSig, path: "/bin/sh",
                              marks: ProcessMarks(launcher: ProcessMarks.launcher(target: shSig, args: shArgs, caller: starter)))
        return ProcessFacts(signing: bashSig, path: "/bin/bash",
                            marks: ProcessMarks(launcher: ProcessMarks.launcher(target: bashSig, args: shArgs, caller: sh)))
    }
    let cmd = "security find-generic-password -a dev -w -s \"Claude Code-credentials\""
    #expect(chain(claude, cmd).marks.launcher?.path == claude.path)
    #expect(exec(sec, read, caller: chain(claude, cmd)).allow)
    // Still only its own entries.
    #expect(!exec(sec, ["security", "find-generic-password", "-w", "-s", "gh:github.com"], caller: chain(claude, cmd)).allow)
    // A shell Claude Code started for something else: its Bash tool wraps every command.
    #expect(!exec(sec, read, caller: chain(claude, "source /Users/dev/.claude/shell-snapshots/s.sh && eval '\(cmd)'")).allow)
    // Someone else's shell.
    #expect(!exec(sec, read, caller: chain(zsh, cmd)).allow)
    // Claude Code started by an install script gets no pass.
    #expect(!exec(sec, read, caller: chain(with(claude, ProcessMarks(script: postinstall)), cmd)).allow)
    #expect(ProcessMarks.launcher(target: shSig, args: ["sh", "-lc", "x"], caller: claude)?.command == "x")
    #expect(ProcessMarks.launcher(target: shSig, args: ["sh", "script.sh"], caller: claude) == nil)
    #expect(ProcessMarks.launcher(target: apple("com.apple.cat"), args: ["cat", "-c", "x"], caller: claude) == nil)

    // What the shell forks doesn't carry the launcher.
    let t = ProcessTracker()
    t.exec(pid: 10, newVersion: 1, marks: chain(claude, cmd).marks)
    t.fork(parentPID: 10, parentVersion: 1, parentPPID: 1, childPID: 11, childVersion: 1)
    #expect(t.marks(pid: 11, version: 1, ppid: 10).launcher == nil)
    #expect(t.marks(pid: 12, version: 1, ppid: 10).launcher == nil)
}

@Test func trackerLooksPastUnrecordedForks() {
    // pyenv (300) approved; pyenv-rehash writes from `$( ( … ) )`: 301 forks 302, neither fork recorded yet.
    let parents: [Int32: Int32] = [302: 301, 301: 300, 300: 200, 200: 1]
    let t = ProcessTracker(parentOf: { parents[$0] ?? 0 })
    t.exec(pid: 300, newVersion: 5, marks: ProcessMarks(approvals: ["approved_pyenv"], injection: "X", packageManager: true))
    let m = t.marks(pid: 302, version: 1, ppid: 301, parentVersion: 1)
    #expect(m.approvals == ["approved_pyenv"])
    // What belongs to that one program start doesn't pass further down.
    #expect(m.injection == nil && !m.packageManager)
    // Nothing known up the chain.
    #expect(ProcessTracker(parentOf: { parents[$0] ?? 0 }).marks(pid: 302, version: 1, ppid: 301).isEmpty)
}

@Test func blockRecordsCarryTheCaller() throws {
    let claude = ProcessFacts(signing: dev("Q6L2SF6YDW", "com.anthropic.claude-code"), path: "/Users/dev/.local/bin/claude",
                              marks: ProcessMarks(approvals: ["approved_brew"]))
    var r = NativeEventRecord(date: Date(timeIntervalSince1970: 1_000), kind: "execBlocked", protectionID: "keychain",
                              ruleIndex: nil, path: "/usr/bin/security", processPath: "/usr/bin/security", pid: 1, ppid: 2,
                              args: ["security"], lineage: [], reason: "x")
    r.caller = NativeEventRecord.CallerInfo(claude)
    let back = try JSONDecoder().decode(NativeEventRecord.self, from: JSONEncoder().encode(r))
    #expect(back.caller?.teamID == "Q6L2SF6YDW")
    #expect(back.caller?.signingID == "com.anthropic.claude-code")
    #expect(back.caller?.marks == "approvals: approved_brew")
}

@Test func narrowedCredentialPaths() {
    let claude = ProcessFacts(signing: dev("Q6L2SF6YDW", "com.anthropic.claude-code"), path: "/Users/dev/.local/bin/claude")
    #expect(file("/Users/dev/.config/gcloud/active_config", claude).allow)
    #expect(file("/Users/dev/.config/gcloud/configurations/config_default", claude).allow)
    #expect(!file("/Users/dev/.config/gcloud/application_default_credentials.json", claude).allow)
    #expect(!file("/Users/dev/.config/gcloud/credentials.db", claude).allow)
    #expect(!file("/Users/dev/.config/gcloud/legacy_credentials/dev@example.com/adc.json", claude).allow)
    // Homebrew's docker reads its own config, nothing else.
    let docker = ProcessFacts(signing: nil, path: "/opt/homebrew/Cellar/docker/29.4.1/bin/docker")
    #expect(file("/Users/dev/.docker/config.json", docker).allow)
    #expect(!file("/Users/dev/.kube/config", docker).allow)
    #expect(!file("/Users/dev/.docker/config.json", ProcessFacts(signing: nil, path: "/tmp/docker")).allow)
}

@Test func appleKeychainServices() {
    let kc = "/Users/dev/Library/Keychains/login.keychain-db"
    for id in ["com.apple.identityservicesd", "com.apple.TelephonyUtilities", "com.apple.ScopedBookmarkAgent",
               "com.apple.iCloudNotificationAgent", "com.apple.security.XPCKeychainSandboxCheck", "com.apple.assistantd"] {
        #expect(file(kc, ProcessFacts(signing: apple(id), path: "/System/Library/x")).allow, "\(id)")
    }
    #expect(!file(kc, ProcessFacts(signing: apple("com.apple.cat"), path: "/bin/cat")).allow)
}

// MARK: Pieces

@Test func packageManagerArgs() {
    let publish = ["publish", "token"]
    #expect(PackageManagerArgs.runs(publish, in: ["npm", "publish"]))
    #expect(PackageManagerArgs.runs(publish, in: ["node", "/r/.yarn/releases/yarn-4.5.0.cjs", "npm", "publish"]))
    #expect(!PackageManagerArgs.runs(publish, in: ["node", "build.js", "publish"]))
    #expect(PackageManagerArgs.startsPackageManager(["/usr/bin/env", "node", "/x/bin/npm", "install"]))
    #expect(!PackageManagerArgs.startsPackageManager(["node", "steal.js", "a", "/x/bin/npm"]))
}

@Test func homebrewAllowSurvivesUpgrades() {
    let m = CodeSigning.matcher(forProcessAt: "/opt/homebrew/Cellar/kubernetes-cli/1.31.0/bin/kubectl", label: "kubectl")
    #expect(m.binaryPath == "/opt/homebrew/Cellar/kubernetes-cli/*/bin/kubectl")
    #expect(Evaluator.matches(m, signing: adhoc, path: "/opt/homebrew/Cellar/kubernetes-cli/1.32.1/bin/kubectl"))
    #expect(!CodeSigning.isHomebrewProgram("/tmp/kubectl"))
}

@Test func oldStateStillLoads() throws {
    let old = #"{"enabled":false,"blockMode":"refuse","allowedApps":{"browsers":[{"label":"Raycast","teamID":"SY64MV22J9"}]}}"#
    let s = try JSONDecoder().decode(ExtensionState.self, from: Data(old.utf8))
    #expect(!s.enabled && s.allowedApps["browsers"]?.count == 1)
    var t = ExtensionState()
    t.disabledProtections = ["wallets"]
    #expect(try JSONDecoder().decode(ExtensionState.self, from: JSONEncoder().encode(t)) == t)
}

@Test func codeSigningRequirementsAreValid() {
    for req in [YikesIDs.appRequirement, YikesIDs.extensionRequirement] {
        var r: SecRequirement?
        #expect(SecRequirementCreateWithString(req as CFString, [], &r) == errSecSuccess)
    }
}

@Test func nativeRecordRoundTrip() throws {
    let r = NativeEventRecord(date: Date(timeIntervalSince1970: 1_000), kind: "fileBlocked", protectionID: "sshKeys",
                              ruleIndex: 0, path: "/k", processPath: "/bin/cat", pid: 5, ppid: 4, args: nil,
                              lineage: ["bash", "Terminal"], reason: "r", risk: "Your servers", quiet: true)
    let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
    let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
    let e = try #require(try dec.decode(NativeEventRecord.self, from: enc.encode(r)).securityEvent)
    #expect(e.kind == .fileBlocked && e.processName == "cat" && e.risk == "Your servers" && e.quiet)
    // Kinds this version doesn't know are skipped.
    let old = #"{"date":"2026-12-07T13:00:00Z","kind":"fileAudited","path":"/x","processPath":"/bin/cat","pid":1,"ppid":0,"lineage":[],"reason":"r"}"#
    #expect(try dec.decode(NativeEventRecord.self, from: Data(old.utf8)).securityEvent == nil)
}

@Test func realSigningOfCatIsPlatform() {
    let info = CodeSigning.info(at: "/bin/cat")
    #expect(info?.isPlatform == true && info?.signingID == "com.apple.cat")
}

@Test func denyForeverIsTheUsersDecision() throws {
    var s = ExtensionState()
    s.deniedApps["registries"] = [ProcessMatcher.platform("com.apple.zsh", "zsh")]
    #expect(s.deniesApp(protectionID: "registries", signing: zsh.signing, processPath: zsh.path))
    #expect(!s.deniesApp(protectionID: "sshKeys", signing: zsh.signing, processPath: zsh.path))
    #expect(try JSONDecoder().decode(ExtensionState.self, from: JSONEncoder().encode(s)) == s)
    // Apple's tools are denied by signing ID, wherever they run from.
    let m = CodeSigning.denyMatcher(forProcessAt: "/bin/zsh", label: "zsh")
    #expect(m.signingID == "com.apple.zsh" && m.platformBinary == true && m.binaryPath == nil)
}
