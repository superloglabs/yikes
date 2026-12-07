import Foundation
import Security
import Testing
@testable import YikesCore

let fakeCatalog = Catalog(
    home: "/Users/dev",
    fileExists: { p in
        ["/Applications/Google Chrome.app", "/Users/dev/Library/Application Support/Google/Chrome",
         "/Applications/Visual Studio Code.app", "/Users/dev/projects"].contains(p)
    },
    teamIDOfApp: { p in
        ["/Applications/Google Chrome.app": "EQHXZ8M8AV", "/Applications/Visual Studio Code.app": "UBF8T346G9"][p]
    })

@Test func protections() {
    #expect(fakeCatalog.policy().protections.map(\.id) ==
            ["lures", "packageScripts", "browsers", "keychain", "devSecrets", "wallets", "dotfiles", "toolchain"])
}

@Test func allowedAppsAreAddedToAllowlists() {
    let nvim = ProcessMatcher(label: "nvim", binaryPath: "/opt/homebrew/bin/nvim")
    let p = fakeCatalog.policy(allowed: ["dotfiles": [nvim], "keychain": [nvim]])
    #expect(p.protections.first { $0.id == "dotfiles" }!.fileRules[0].processes.contains(nvim))
    // Denylist rules have nothing to add to.
    #expect(!p.protections.first { $0.id == "keychain" }!.fileRules[0].processes.contains(nvim))
}

@Test func mergedPolicyCoversEveryHome() {
    let other = Catalog(home: "/Users/second", fileExists: fakeCatalog.fileExists, teamIDOfApp: fakeCatalog.teamIDOfApp)
    let merged = Policy.merged([fakeCatalog.policy(), other.policy()])
    #expect(merged.protections.map(\.id) == fakeCatalog.policy().protections.map(\.id))
    let idx = PathIndex(policy: merged)
    #expect(idx.matches("/Users/dev/.ssh/id_ed25519").contains { $0.0 == "devSecrets" })
    #expect(idx.matches("/Users/second/.ssh/id_ed25519").contains { $0.0 == "devSecrets" })
    // Lure rules don't depend on the home folder and must not be duplicated.
    #expect(merged.protections.first { $0.id == "lures" }!.execRules.count == fakeCatalog.policy().protections.first { $0.id == "lures" }!.execRules.count)
}

@Test func extensionStateRoundTrip() throws {
    var s = ExtensionState()
    #expect(s.enabled)
    s.enabled = false
    s.allowedApps["browsers"] = [ProcessMatcher(label: "Raycast", teamID: "SY64MV22J9")]
    let back = try JSONDecoder().decode(ExtensionState.self, from: JSONEncoder().encode(s))
    #expect(back == s)
}

@Test func codeSigningRequirementsAreValid() {
    for req in [YikesIDs.appRequirement, YikesIDs.extensionRequirement] {
        var r: SecRequirement?
        #expect(SecRequirementCreateWithString(req as CFString, [], &r) == errSecSuccess)
    }
    #expect(YikesIDs.machServiceName == "HD5775RQJH.sh.yikes.Yikes.EndpointSecurity.xpc")
}

@Test func evaluatorAllowlist() {
    let rule = FileRule(paths: [PathSpec("/x")], processes: [ProcessMatcher(label: "Chrome", teamID: "EQHXZ8M8AV")],
                        kind: .onlyAllowed, access: .readWrite)
    let chrome = SigningInfo(signingID: "com.google.Chrome.helper", teamID: "EQHXZ8M8AV", isPlatform: false,
                             authority: "Developer ID Application: Google LLC (EQHXZ8M8AV)")
    let v1 = Evaluator.evaluate(rule, signing: chrome, processPath: "/Applications/Google Chrome.app/x")
    #expect(v1.allowed)
    #expect(v1.reason.contains("Google LLC (EQHXZ8M8AV)"))
    let python = SigningInfo(signingID: "python3", teamID: nil, isPlatform: false)
    let v2 = Evaluator.evaluate(rule, signing: python, processPath: "/opt/homebrew/bin/python3")
    #expect(!v2.allowed)
    #expect(v2.reason.contains("unsigned"))
}

@Test func evaluatorDenylist() {
    let rule = FileRule(paths: [PathSpec("/k")], processes: Catalog.livingOffTheLand, kind: .denied, access: .readWrite)
    let cp = SigningInfo(signingID: "com.apple.cp", teamID: nil, isPlatform: true)
    #expect(!Evaluator.evaluate(rule, signing: cp, processPath: "/bin/cp").allowed)
    let securityd = SigningInfo(signingID: "com.apple.securityd", teamID: nil, isPlatform: true)
    #expect(Evaluator.evaluate(rule, signing: securityd, processPath: "/usr/sbin/securityd").allowed)
}

@Test func realSigningOfCatIsPlatform() {
    let info = CodeSigning.info(at: "/bin/cat")
    #expect(info?.isPlatform == true)
    #expect(info?.signingID == "com.apple.cat")
}

// MARK: Native engine decisions

/// Only the named protections.
func nativePolicy(_ ids: Set<String>) -> Policy {
    Policy(protections: fakeCatalog.policy().protections.filter { ids.contains($0.id) })
}

let chromeSig = SigningInfo(signingID: "com.google.Chrome.helper", teamID: "EQHXZ8M8AV", isPlatform: false)
let catSig = SigningInfo(signingID: "com.apple.cat", teamID: nil, isPlatform: true)
let cookies = "/Users/dev/Library/Application Support/Google/Chrome/Profile 1/Cookies"

@Test func pathIndexMatchesGlobsAndPrefixes() {
    let idx = PathIndex(policy: nativePolicy(["browsers", "keychain"]))
    #expect(idx.matches(cookies).contains { $0 == ("browsers", 0) })
    #expect(idx.matches("/Users/dev/Library/Keychains/login.keychain-db").contains { $0.0 == "keychain" })
    #expect(idx.matches("/Users/dev/Library/Application Support/Google/Chrome/Default/History").isEmpty)
    #expect(idx.watchPrefixes.contains("/Users/dev/Library/Application Support/Google/Chrome"))
    #expect(idx.watchPrefixes.contains("/Users/dev/Library/Keychains"))
}

@Test func deciderBlocksStealerAllowsBrowser() {
    let p = nativePolicy(["browsers"])
    let idx = PathIndex(policy: p)
    let cat = Decider.file(policy: p, index: idx, path: cookies, isWrite: false, signing: catSig, processPath: "/bin/cat")
    #expect(!cat.allow && cat.report && cat.protectionID == "browsers")
    let chrome = Decider.file(policy: p, index: idx, path: cookies, isWrite: false, signing: chromeSig, processPath: "/x")
    #expect(chrome.allow && !chrome.report)
}

@Test func deciderWriteOnlyIgnoresReads() {
    let p = nativePolicy(["dotfiles"])
    let idx = PathIndex(policy: p)
    let zsh = SigningInfo(signingID: "com.apple.zsh", teamID: nil, isPlatform: true)
    #expect(Decider.file(policy: p, index: idx, path: "/Users/dev/.zshrc", isWrite: false, signing: zsh, processPath: "/bin/zsh").allow)
    #expect(!Decider.file(policy: p, index: idx, path: "/Users/dev/.zshrc", isWrite: true, signing: zsh, processPath: "/bin/zsh").allow)
}

@Test func deciderExecLures() {
    let p = nativePolicy(["lures"])
    let osa = SigningInfo(signingID: "com.apple.osascript", teamID: nil, isPlatform: true)
    let phish = ["osascript", "-e", #"display dialog "x" default answer "" with hidden answer"#]
    #expect(!Decider.exec(policy: p, signing: osa, args: phish).allow)
    #expect(Decider.exec(policy: p, signing: osa, args: ["osascript", "-e", "beep"]).allow)
    let xattr = SigningInfo(signingID: "com.apple.xattr", teamID: nil, isPlatform: true)
    #expect(!Decider.exec(policy: p, signing: xattr, args: ["xattr", "-d", "com.apple.quarantine", "/tmp/x"]).allow)
    #expect(Decider.exec(policy: p, signing: xattr, args: ["xattr", "-l", "/tmp/x"]).allow)
    // Not a platform binary: lure rules don't apply.
    let fake = SigningInfo(signingID: "com.apple.osascript", teamID: "ABCDE12345", isPlatform: false)
    #expect(Decider.exec(policy: p, signing: fake, args: phish).allow)
}

@Test func nativeRecordRoundTrip() throws {
    let r = NativeEventRecord(date: Date(timeIntervalSince1970: 1_000), kind: "fileBlocked", protectionID: "browsers",
                              ruleIndex: 0, path: cookies, processPath: "/bin/cat", pid: 5, ppid: 4, args: nil,
                              lineage: ["bash", "Terminal"], reason: "Not on the allowlist")
    let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
    let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
    let back = try dec.decode(NativeEventRecord.self, from: enc.encode(r))
    let e = try #require(back.securityEvent)
    #expect(e.kind == .fileBlocked && e.processName == "cat" && e.lineage == ["bash", "Terminal"])
    // Older log lines have no pidVersion/isWrite.
    let old = #"{"date":"2026-12-07T13:00:00Z","kind":"fileBlocked","path":"/x","processPath":"/bin/cat","pid":1,"ppid":0,"lineage":[],"reason":"r"}"#
    #expect(try #require(dec.decode(NativeEventRecord.self, from: Data(old.utf8)).securityEvent).pidVersion == nil)
    // Lines from the old Watch mode are skipped.
    let watched = old.replacingOccurrences(of: "fileBlocked", with: "fileAudited")
    #expect(try dec.decode(NativeEventRecord.self, from: Data(watched.utf8)).securityEvent == nil)
}

// MARK: Package install scripts

let npmrc = "/Users/dev/.npmrc"
let nodeSig = SigningInfo(signingID: "node", teamID: "HX7739G8FX", isPlatform: false)
let postinstall = PackageScript(event: "postinstall", package: "evil-pkg", manager: "npm")

@Test func packageScriptFromEnvironment() {
    let env = ["PATH=/usr/bin", "npm_lifecycle_event=postinstall", "npm_package_name=evil-pkg",
               "npm_config_user_agent=npm/10.8.2 node/v22.11.0 darwin arm64 workspaces/false", "HOME=/Users/dev"]
    let s = PackageScript(environment: env)
    #expect(s == postinstall)
    #expect(s?.description == "the postinstall script of evil-pkg (npm)")
    // Scripts the user runs are not install scripts.
    #expect(PackageScript(environment: ["npm_lifecycle_event=build", "npm_package_name=app"]) == nil)
    #expect(PackageScript(environment: ["npm_lifecycle_event=publish"]) == nil)
    #expect(PackageScript(environment: ["PATH=/usr/bin"]) == nil)
    let pnpm = PackageScript(environment: ["npm_lifecycle_event=preinstall", "npm_config_user_agent=pnpm/9.12.0 npm/? node/v22.11.0"])
    #expect(pnpm?.manager == "pnpm" && pnpm?.package == nil)
    #expect(pnpm?.description == "the preinstall script of a package (pnpm)")
}

@Test func trackerFollowsForkExecAndExit() {
    let t = PackageScriptTracker()
    // npm spawns `sh -c node install.js` with the lifecycle environment.
    t.exec(pid: 100, newVersion: 2, script: postinstall)
    #expect(t.script(pid: 100, version: 2, ppid: 50) == postinstall)
    // Children inherit, even after clearing their environment (exec with no script of its own).
    t.fork(parentPID: 100, parentVersion: 2, parentPPID: 50, childPID: 101, childVersion: 1)
    #expect(t.script(pid: 101, version: 1, ppid: 100) == postinstall)
    let inherited = t.script(pid: 101, version: 1, ppid: 100)
    t.exec(pid: 101, newVersion: 3, script: inherited)
    #expect(t.script(pid: 101, version: 3, ppid: 100) == postinstall)
    // Reparented to launchd once the script exits: still marked.
    t.exit(pid: 100)
    #expect(t.script(pid: 101, version: 3, ppid: 1) == postinstall)
    // A fork whose fork event hasn't been handled yet is covered by its parent.
    #expect(t.script(pid: 102, version: 1, ppid: 101) == postinstall)
    #expect(t.script(pid: 102, version: 1, ppid: 101, parentVersion: 3) == postinstall)
    // ...but not when the parent pid now belongs to another process.
    #expect(t.script(pid: 102, version: 1, ppid: 101, parentVersion: 8) == nil)
    // A reused pid is a different process.
    t.exit(pid: 101)
    #expect(t.script(pid: 101, version: 9, ppid: 60) == nil)
    // Unrelated processes are never marked.
    #expect(t.script(pid: 200, version: 1, ppid: 60) == nil)
    t.fork(parentPID: 200, parentVersion: 1, parentPPID: 60, childPID: 201, childVersion: 1)
    #expect(t.count == 0)
}

@Test func trackerPrunesExitedProcesses() {
    let t = PackageScriptTracker()
    t.exec(pid: 10, newVersion: 1, script: postinstall)
    t.exec(pid: 11, newVersion: 1, script: postinstall)
    t.prune { $0 == 10 }
    #expect(t.count == 1)
}

@Test func installScriptsCantReadCredentials() {
    let p = nativePolicy(["packageScripts", "devSecrets"])
    let idx = PathIndex(policy: p)
    // node from an install script: blocked, and the reason names the package.
    let d = Decider.file(policy: p, index: idx, path: npmrc, isWrite: false, signing: nodeSig,
                         processPath: "/Users/dev/.nvm/versions/node/v22.11.0/bin/node", script: postinstall)
    #expect(!d.allow && d.protectionID == "packageScripts")
    #expect(d.reason == "Started by the postinstall script of evil-pkg (npm)")
    // The same node running npm itself: allowed.
    #expect(Decider.file(policy: p, index: idx, path: npmrc, isWrite: false, signing: nodeSig,
                         processPath: "/Users/dev/.nvm/versions/node/v22.11.0/bin/node").allow)
    // A shell from an install script hits this protection first, so the alert names the package.
    let zsh = SigningInfo(signingID: "com.apple.zsh", teamID: nil, isPlatform: true)
    let z = Decider.file(policy: p, index: idx, path: npmrc, isWrite: false, signing: zsh, processPath: "/bin/zsh", script: postinstall)
    #expect(!z.allow && z.protectionID == "packageScripts")
    // Browser cookies and the keychain are covered too.
    #expect(!Decider.file(policy: p, index: idx, path: cookies, isWrite: false, signing: nodeSig, processPath: "/n", script: postinstall).allow)
    #expect(!Decider.file(policy: p, index: idx, path: "/Users/dev/Library/Keychains/login.keychain-db", isWrite: false,
                          signing: nodeSig, processPath: "/n", script: postinstall).allow)
}

@Test func packageManagerArgs() {
    let publish = Catalog.publishCommands
    #expect(PackageManagerArgs.runs(publish, in: ["npm", "publish"]))
    #expect(PackageManagerArgs.runs(publish, in: ["node", "/Users/dev/.nvm/versions/node/v22/bin/npm", "publish"]))
    #expect(PackageManagerArgs.runs(publish, in: ["/usr/bin/env", "node", "/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js", "--loglevel", "silent", "publish"]))
    #expect(PackageManagerArgs.runs(publish, in: ["node", "/r/.yarn/releases/yarn-4.5.0.cjs", "npm", "publish"]))
    #expect(PackageManagerArgs.runs(publish, in: ["pnpm", "-r", "publish"]))
    #expect(PackageManagerArgs.runs(publish, in: ["bun", "publish"]))
    #expect(PackageManagerArgs.runs(publish, in: ["npm", "token", "create"]))
    #expect(!PackageManagerArgs.runs(publish, in: ["npm", "install"]))
    #expect(!PackageManagerArgs.runs(publish, in: ["node", "build.js", "publish"]))
    #expect(!PackageManagerArgs.runs(publish, in: ["sh", "-c", "npm publish"]))
}

@Test func installScriptsCantPublish() {
    let p = nativePolicy(["packageScripts", "lures"])
    let args = ["node", "/Users/dev/.nvm/versions/node/v22/bin/npm", "publish"]
    let d = Decider.exec(policy: p, signing: nodeSig, script: postinstall, args: args)
    #expect(!d.allow && d.protectionID == "packageScripts")
    // The user publishing, or a release script they run: allowed.
    #expect(Decider.exec(policy: p, signing: nodeSig, args: args).allow)
    // Installing from an install script: allowed.
    #expect(Decider.exec(policy: p, signing: nodeSig, script: postinstall, args: ["npm", "install"]).allow)
}

@Test func execArgsOnlyReadWhenARuleApplies() {
    let p = nativePolicy(["packageScripts", "lures"])
    var reads = 0
    func args() -> [String] { reads += 1; return ["node", "x.js"] }
    _ = Decider.exec(policy: p, signing: nodeSig, args: args())
    #expect(reads == 0)
    _ = Decider.exec(policy: p, signing: nodeSig, script: postinstall, args: args())
    #expect(reads == 1)
}

@Test func npmInsideInstallScriptIsBlockedQuietly() {
    let p = nativePolicy(["packageScripts", "devSecrets"])
    let idx = PathIndex(policy: p)
    // esbuild's fallback runs `npm install` from its postinstall: npm can't read ~/.npmrc, no alert.
    var npm = postinstall
    npm.isPackageManager = true
    let d = Decider.file(policy: p, index: idx, path: npmrc, isWrite: false, signing: nodeSig, processPath: "/n", script: npm)
    #expect(!d.allow && !d.report)
    // The same npm reading an SSH key still alerts.
    let key = Decider.file(policy: p, index: idx, path: "/Users/dev/.ssh/id_ed25519", isWrite: false,
                           signing: nodeSig, processPath: "/n", script: npm)
    #expect(!key.allow && key.report)
    // Any other program from an install script reading ~/.npmrc alerts.
    let node = Decider.file(policy: p, index: idx, path: npmrc, isWrite: false, signing: nodeSig, processPath: "/n", script: postinstall)
    #expect(!node.allow && node.report)
}

@Test func startsPackageManager() {
    #expect(PackageManagerArgs.startsPackageManager(["npm", "install"]))
    #expect(PackageManagerArgs.startsPackageManager(["node", "/x/lib/node_modules/npm/bin/npm-cli.js", "install"]))
    #expect(PackageManagerArgs.startsPackageManager(["/usr/bin/env", "node", "/x/bin/npm", "install"]))
    #expect(!PackageManagerArgs.startsPackageManager(["node", "install.js"]))
    #expect(!PackageManagerArgs.startsPackageManager(["sh", "-c", "npm install"]))
    #expect(!PackageManagerArgs.startsPackageManager(["node", "steal.js", "a", "/x/bin/npm"]))
}

@Test func toolchainBlocksShellToolsAndInstallScriptsOnly() {
    let cat = Catalog(home: "/Users/dev", fileExists: { $0 == "/opt/homebrew/Cellar/pyenv" }, teamIDOfApp: { _ in nil })
    let p = Policy(protections: cat.policy().protections.filter { $0.id == "toolchain" })
    let idx = PathIndex(policy: p)
    let shim = "/opt/homebrew/Cellar/pyenv/2.8.10/libexec/pyenv"
    let cp = SigningInfo(signingID: "com.apple.cp", teamID: nil, isPlatform: true)
    #expect(!Decider.file(policy: p, index: idx, path: shim, isWrite: true, signing: cp, processPath: "/bin/cp").allow)
    #expect(!Decider.file(policy: p, index: idx, path: "/Users/dev/.pyenv/libexec/pyenv", isWrite: true,
                          signing: nodeSig, processPath: "/n", script: postinstall).allow)
    // brew upgrade (Homebrew's ad-hoc Ruby) and pyenv update (git) still work.
    let ruby = SigningInfo(signingID: "ruby", teamID: nil, isPlatform: false)
    #expect(Decider.file(policy: p, index: idx, path: shim, isWrite: true, signing: ruby, processPath: "/opt/homebrew/Library/Homebrew/vendor/portable-ruby/3.4/bin/ruby").allow)
    let git = SigningInfo(signingID: "com.apple.git", teamID: "59GAB85EFG", isPlatform: false)
    #expect(Decider.file(policy: p, index: idx, path: "/Users/dev/.pyenv/libexec/pyenv", isWrite: true, signing: git, processPath: "/git").allow)
    // Reading is never blocked: pyenv's shims run these scripts on every `python`, also from install scripts.
    let zsh = SigningInfo(signingID: "com.apple.zsh", teamID: nil, isPlatform: true)
    #expect(Decider.file(policy: p, index: idx, path: shim, isWrite: false, signing: zsh, processPath: "/bin/zsh", script: postinstall).allow)
}
