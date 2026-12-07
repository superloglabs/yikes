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

@Test func fixedModes() {
    let p = fakeCatalog.policy()
    func mode(_ id: String) -> Enforcement? { p.protections.first { $0.id == id }?.enforcement }
    for id in ["lures", "browsers", "keychain", "devSecrets", "wallets", "dotfiles"] { #expect(mode(id) == .enforce) }
    for id in ["agentConfig", "launchAgents", "toolchain"] { #expect(mode(id) == .audit) }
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

func nativePolicy(_ e: [String: Enforcement]) -> Policy {
    var p = fakeCatalog.policy()
    for i in p.protections.indices { p.protections[i].enforcement = e[p.protections[i].id] ?? .off }
    return p
}

let chromeSig = SigningInfo(signingID: "com.google.Chrome.helper", teamID: "EQHXZ8M8AV", isPlatform: false)
let catSig = SigningInfo(signingID: "com.apple.cat", teamID: nil, isPlatform: true)
let cookies = "/Users/dev/Library/Application Support/Google/Chrome/Profile 1/Cookies"

@Test func pathIndexMatchesGlobsAndPrefixes() {
    let idx = PathIndex(policy: nativePolicy(["browsers": .enforce, "keychain": .enforce]))
    #expect(idx.matches(cookies).contains { $0 == ("browsers", 0) })
    #expect(idx.matches("/Users/dev/Library/Keychains/login.keychain-db").contains { $0.0 == "keychain" })
    #expect(idx.matches("/Users/dev/Library/Application Support/Google/Chrome/Default/History").isEmpty)
    #expect(idx.watchPrefixes.contains("/Users/dev/Library/Application Support/Google/Chrome"))
    #expect(idx.watchPrefixes.contains("/Users/dev/Library/Keychains"))
}

@Test func deciderBlocksStealerAllowsBrowser() {
    let p = nativePolicy(["browsers": .enforce])
    let idx = PathIndex(policy: p)
    let cat = Decider.file(policy: p, index: idx, path: cookies, isWrite: false, signing: catSig, processPath: "/bin/cat")
    #expect(!cat.allow && cat.report && cat.protectionID == "browsers")
    let chrome = Decider.file(policy: p, index: idx, path: cookies, isWrite: false, signing: chromeSig, processPath: "/x")
    #expect(chrome.allow && !chrome.report)
}

@Test func deciderWatchReportsEverything() {
    let p = nativePolicy(["browsers": .audit])
    let idx = PathIndex(policy: p)
    let d = Decider.file(policy: p, index: idx, path: cookies, isWrite: false, signing: chromeSig, processPath: "/x")
    #expect(d.allow && d.report)
}

@Test func deciderWriteOnlyIgnoresReads() {
    let p = nativePolicy(["dotfiles": .enforce])
    let idx = PathIndex(policy: p)
    let zsh = SigningInfo(signingID: "com.apple.zsh", teamID: nil, isPlatform: true)
    #expect(Decider.file(policy: p, index: idx, path: "/Users/dev/.zshrc", isWrite: false, signing: zsh, processPath: "/bin/zsh").allow)
    #expect(!Decider.file(policy: p, index: idx, path: "/Users/dev/.zshrc", isWrite: true, signing: zsh, processPath: "/bin/zsh").allow)
}

@Test func deciderExecLures() {
    let p = nativePolicy(["lures": .enforce])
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
    let e = back.securityEvent
    #expect(e.kind == .fileBlocked && e.processName == "cat" && e.lineage == ["bash", "Terminal"])
    // Older log lines have no pidVersion/isWrite.
    let old = #"{"date":"2026-12-07T13:00:00Z","kind":"fileBlocked","path":"/x","processPath":"/bin/cat","pid":1,"ppid":0,"lineage":[],"reason":"r"}"#
    #expect(try dec.decode(NativeEventRecord.self, from: Data(old.utf8)).securityEvent.pidVersion == nil)
}
