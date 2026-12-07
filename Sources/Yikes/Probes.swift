import Foundation
import YikesCore

/// A harmless imitation of what an infostealer does against one protection.
struct Probe {
    let description: String
    /// Shown to the user so they know exactly what runs.
    let command: String
    let executable: String
    let arguments: [String]
    /// Added to the probe's environment.
    var environment: [String: String] = [:]
    /// False when macOS's own app-data protection would block Yikes itself, which would
    /// make the result meaningless. Those are shown as a command to run in a terminal.
    var runsInApp = true
}

struct ProbeResult: Equatable {
    let date: Date
    let exitCode: Int32
    let output: String
    let blocked: Bool
}

enum Probes {
    static func probe(for p: Protection) -> Probe? {
        if p.id == "lures" {
            // Run osascript directly (not through a shell) so the exec rule sees these arguments.
            let script = #"display dialog "Yikes test: this imitates a fake password prompt. Press Cancel." default answer "" with hidden answer"#
            return Probe(description: "Opens the kind of fake password dialog stealers use. With Block on, it never appears.",
                         command: "osascript -e '\(script)'",
                         executable: "/usr/bin/osascript", arguments: ["-e", script])
        }
        guard let rule = p.fileRules.first else { return nil }
        switch rule.kind {
        case .deniedToPackageScripts where rule.access == .readWrite:
            // wc isn't one of the blocked shell tools, so only this protection can stop it.
            guard let target = p.fileRules.lazy.filter({ $0.kind == .deniedToPackageScripts && $0.access == .readWrite })
                .compactMap(firstExisting).first else { return nil }
            return Probe(description: "Reads a protected file the way a malicious postinstall script would, with the environment npm gives install scripts. wc only counts bytes.",
                         command: "npm_lifecycle_event=postinstall npm_package_name=yikes-probe wc -c \(shellPath(target))",
                         executable: "/usr/bin/wc", arguments: ["-c", target],
                         environment: ["npm_lifecycle_event": "postinstall", "npm_package_name": "yikes-probe",
                                       "npm_config_user_agent": "npm/0 yikes-probe"])
        default:
            break
        }
        if let spec = rule.paths.first, isOtherAppsData(spec.path) {
            // Don't look inside: just show a typical path for the user to try from a terminal.
            let target = spec.path.replacingOccurrences(of: "/*/", with: "/Default/")
            return Probe(description: "Reads a protected file with cat, the way a pasted stealer command would. Run it in your terminal: macOS keeps Yikes itself out of other apps' folders.",
                         command: "cat \(shellPath(target)) > /dev/null",
                         executable: "/bin/cat", arguments: [target], runsInApp: false)
        }
        guard let target = firstExisting(rule) else { return nil }
        switch rule.access {
        case .readWrite:
            return Probe(description: "Reads a protected file with cat, the way a stealer script would. The content goes to /dev/null.",
                         command: "cat \(shellPath(target)) > /dev/null",
                         executable: "/bin/cat", arguments: [target])
        case .writeOnly:
            // Opens the file for appending without writing anything, so the content never changes.
            return Probe(description: "Opens a protected file for writing from a shell, the way a malicious setup script would. Nothing is written.",
                         command: ": >> \(shellPath(target))",
                         executable: "/bin/sh", arguments: ["-c", ": >> \"$1\"", "probe", target])
        }
    }

    static func run(_ probe: Probe, timeout: TimeInterval = 15) -> ProbeResult {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: probe.executable)
        p.arguments = probe.arguments
        if !probe.environment.isEmpty {
            p.environment = ProcessInfo.processInfo.environment.merging(probe.environment) { $1 }
        }
        let out = Pipe()
        p.standardOutput = FileHandle.nullDevice
        p.standardError = out
        do { try p.run() } catch {
            return ProbeResult(date: Date(), exitCode: -1, output: error.localizedDescription, blocked: true)
        }
        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline { usleep(100_000) }
        if p.isRunning { p.terminate() }
        p.waitUntilExit()
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        // Exec denial kills the process before it starts; file denial returns EPERM.
        let blocked = text.contains("Operation not permitted") || p.terminationReason == .uncaughtSignal
            || (probe.executable.hasSuffix("osascript") && p.terminationStatus != 0 && !text.contains("User canceled"))
        return ProbeResult(date: Date(), exitCode: p.terminationStatus, output: text, blocked: blocked)
    }

    /// First protected path that exists on this Mac (globs expanded).
    static func firstExisting(_ rule: FileRule) -> String? {
        let fm = FileManager.default
        for spec in rule.paths where !isOtherAppsData(spec.path) {
            for path in expand(spec.path) {
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: path, isDirectory: &isDir) else { continue }
                if !isDir.boolValue { return path }
                // Prefix rule on a directory: pick a file inside it.
                if spec.isPrefix, let name = (try? fm.contentsOfDirectory(atPath: path))?.sorted()
                    .first(where: { !$0.hasPrefix(".") && !isDirectory((path as NSString).appendingPathComponent($0)) }) {
                    return (path as NSString).appendingPathComponent(name)
                }
            }
        }
        return nil
    }

    static func isOtherAppsData(_ path: String) -> Bool {
        let lib = NSHomeDirectory() + "/Library/"
        return ["Application Support/", "Containers/", "Group Containers/"].contains { path.hasPrefix(lib + $0) }
    }

    static func isDirectory(_ p: String) -> Bool {
        var d: ObjCBool = false
        return FileManager.default.fileExists(atPath: p, isDirectory: &d) && d.boolValue
    }

    static func expand(_ pattern: String) -> [String] {
        guard pattern.contains("*") else { return [pattern] }
        var g = glob_t()
        defer { globfree(&g) }
        guard glob(pattern, 0, nil, &g) == 0 else { return [] }
        return (0..<Int(g.gl_pathc)).compactMap { g.gl_pathv[$0].map { String(cString: $0) } }
    }

    static func tilde(_ p: String) -> String { (p as NSString).abbreviatingWithTildeInPath }

    /// Path for pasting into a shell: "$HOME/…" in double quotes, so it expands and survives spaces.
    /// (A quoted "~" is not expanded by the shell.)
    static func shellPath(_ p: String) -> String {
        let home = NSHomeDirectory()
        var s = p.hasPrefix(home + "/") ? "$HOME" + p.dropFirst(home.count) : p
        for ch in ["\\", "\"", "`"] { s = s.replacingOccurrences(of: ch, with: "\\" + ch) }
        return "\"" + s + "\""
    }
}
