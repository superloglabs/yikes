import Foundation

/// What the app and the Endpoint Security extension share: identities, file locations and the
/// XPC interface the app uses to switch protection and add exceptions.
public enum YikesIDs {
    public static let teamID = "HD5775RQJH"
    public static let appID = "sh.yikes.Yikes"
    public static let extensionID = "sh.yikes.Yikes.EndpointSecurity"
    /// Must match NSEndpointSecurityMachServiceName in the extension's Info.plist (scripts/build-dev.sh).
    public static let machServiceName = "\(teamID).\(extensionID).xpc"

    /// Root-owned directory the extension keeps its state and event log in.
    public static let dataDir = "/Library/Application Support/Yikes"
    public static let statePath = dataDir + "/state.json"
    public static let eventLogPath = dataDir + "/native-events.jsonl"

    /// Only the Yikes app from this team may control the extension.
    public static let appRequirement =
        "identifier \"\(appID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
    /// The app only talks to the extension from this team.
    public static let extensionRequirement =
        "identifier \"\(extensionID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
}

/// Persistent state, owned by the extension. Two parts: which rules are on, and the user's own
/// decisions, which apply on top of the rules.
public struct ExtensionState: Codable, Equatable, Sendable {
    // Rules
    /// Master switch.
    public var enabled = true
    /// Protections the user switched off.
    public var disabledProtections: [String] = []

    // User decisions
    /// Apps the user allowed to break a protection's rules, per protection id.
    public var allowedApps: [String: [ProcessMatcher]] = [:]
    /// Apps the user always denies for a protection: refused without asking.
    public var deniedApps: [String: [ProcessMatcher]] = [:]

    public init() {}

    /// Whether the user chose to always deny this program for this protection.
    public func deniesApp(protectionID: String, signing: SigningInfo?, processPath: String) -> Bool {
        (deniedApps[protectionID] ?? []).contains { Evaluator.matches($0, signing: signing, path: processPath) }
    }

    /// Whether the user allowed this program to break this protection's rules.
    public func allowsApp(protectionID: String, signing: SigningInfo?, processPath: String) -> Bool {
        guard Policy.builtIn.protection(protectionID)?.alwaysAllowOffered != false else { return false }
        return (allowedApps[protectionID] ?? []).contains { Evaluator.matches($0, signing: signing, path: processPath) }
    }

    /// Missing keys keep their defaults, so state saved by an older version still loads.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        disabledProtections = try c.decodeIfPresent([String].self, forKey: .disabledProtections) ?? []
        allowedApps = try c.decodeIfPresent([String: [ProcessMatcher]].self, forKey: .allowedApps) ?? [:]
        deniedApps = try c.decodeIfPresent([String: [ProcessMatcher]].self, forKey: .deniedApps) ?? [:]
    }
}

/// A question from the extension to the app: allow this blocked access or not? The program is
/// paused until the answer.
public struct PromptRequest: Codable, Sendable {
    public var id: UUID
    public var record: NativeEventRecord

    public init(id: UUID = UUID(), record: NativeEventRecord) {
        self.id = id
        self.record = record
    }
}

/// XPC interface vended by the extension. Arguments are JSON where the type isn't plain.
@objc public protocol YikesControl {
    /// Replies with JSON-encoded ExtensionState.
    func getState(reply: @escaping (Data?) -> Void)
    func setEnabled(_ enabled: Bool, reply: @escaping (Bool) -> Void)
    /// Switches one protection on or off.
    func setProtection(_ id: String, enabled: Bool, reply: @escaping (Bool) -> Void)
    /// `matcher` is a JSON-encoded ProcessMatcher.
    func allowApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void)
    func removeApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void)
    /// Always deny this program for this protection. `matcher` is a JSON-encoded ProcessMatcher.
    func denyApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void)
    func removeDeniedApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void)
    /// Lets one running process through this protection until it exits.
    func allowProcess(_ pid: Int32, pidVersion: Int32, protectionID: String, reply: @escaping (Bool) -> Void)
    /// The calling app answers questions (YikesPrompter) on this connection from now on.
    func registerForPrompts(reply: @escaping (Bool) -> Void)
}

/// XPC interface the app vends back to the extension, on the same connection.
@objc public protocol YikesPrompter {
    /// `request` is a JSON-encoded PromptRequest. Reply true to allow.
    func ask(_ request: Data, reply: @escaping (Bool) -> Void)
}

/// Runs a block at most once. XPC can call both a reply and an error handler, and a timeout can
/// race an answer.
public final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    public init() {}

    public func run(_ f: () -> Void) {
        lock.lock()
        let first = !done
        done = true
        lock.unlock()
        if first { f() }
    }
}
